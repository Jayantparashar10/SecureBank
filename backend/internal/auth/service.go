// Package auth handles accounts: registration and email verification, the
// authenticator and recovery codes, sign-in, password recovery and the
// security settings.
package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/audit"
	"securebank/internal/captcha"
	"securebank/internal/mail"
	"securebank/internal/otp"
	"securebank/internal/pin"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/store"
)

// CaptchaVerifier checks a Turnstile token (captcha.Verifier).
type CaptchaVerifier interface {
	Verify(ctx context.Context, token string, ip netip.Addr) error
}

// BreachChecker looks a password up in known breaches (breach.Checker).
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// Service implements the account flows.
type Service struct {
	pool      *pgxpool.Pool
	sessions  *session.Manager
	otp       *otp.Service
	mailer    otp.Mailer
	captcha   CaptchaVerifier
	breach    BreachChecker
	authn     *Authenticator
	pins      *pin.Service
	deviceKey []byte
	auditKey  []byte
	limiter   *ratelimit.Limiter
	dummyHash string // verified for unknown customer IDs, so login timing matches
}

// Deps are the Service's dependencies.
type Deps struct {
	Pool      *pgxpool.Pool
	Sessions  *session.Manager
	OTP       *otp.Service
	Mailer    otp.Mailer
	Captcha   CaptchaVerifier
	Breach    BreachChecker
	Authn     *Authenticator
	PINs      *pin.Service
	DeviceKey []byte // DEVICE_COOKIE_KEY
	AuditKey  []byte // AUDIT_HMAC_KEY
	Limiter   *ratelimit.Limiter
}

// NewService wires the account flows to their dependencies.
func NewService(d Deps) *Service {
	dummy, err := crypto.HashPassword(base64.RawStdEncoding.EncodeToString(crypto.RandomBytes(16)))
	if err != nil {
		panic("auth: dummy password hash: " + err.Error()) // Argon2id with fixed parameters cannot fail
	}
	return &Service{pool: d.Pool, sessions: d.Sessions, otp: d.OTP, mailer: d.Mailer, captcha: d.Captcha,
		breach: d.Breach, authn: d.Authn, pins: d.PINs, deviceKey: d.DeviceKey, auditKey: d.AuditKey,
		limiter: d.Limiter, dummyHash: dummy}
}

// Errors shown to the client.
var (
	errCaptcha          = httpx.Validation(map[string]string{"captcha_token": "Complete the CAPTCHA check and try again."})
	errBreached         = httpx.Validation(map[string]string{"password": "This password has appeared in a data breach. Choose a different one."})
	errBadCode          = httpx.Validation(map[string]string{"otp": "That code is incorrect or has expired."})
	errCodeLocked       = &httpx.Error{Status: http.StatusLocked, Code: "locked", Message: "Too many wrong codes. Request a new code."}
	errAlreadyVerified  = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Your email address is already verified."}
	errVerifyEmailFirst = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Verify your email address first."}
	errEmailTaken       = errors.New("email already registered") // internal only: never reaches the client
	errBadTOTP          = httpx.Validation(map[string]string{"code": "That code is incorrect. Check the time on your phone and try the newest code."})
	errTOTPEnrolled     = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Your authenticator is already set up."}
	errTOTPNotStarted   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Start authenticator setup first."}
	errSetUpTOTPFirst   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Set up your authenticator app first."}
)

// RegisterInput is a validated sign-up form.
type RegisterInput struct {
	FullName, Email, Mobile, Password, CaptchaToken string
}

// Client is where a request came from.
type Client struct {
	IP        netip.Addr
	UserAgent string
}

// A "phantom" session is what a sign-up with an already-registered email gets:
// an onboarding session with no user behind it. It answers the next steps the
// way a real new account would (wrong code, lock after 3, 60 s resend), so the
// form never reveals who has an account. Its state lives in the session.
const (
	phantomSentAt   = "phantom_code_sent_at"
	phantomAttempts = "phantom_code_attempts"
	phantomCode     = "phantom_challenge_id" // only this ID counts towards the lock, as a real challenge's own attempts do
	phantomName     = "phantom_name"         // GET /auth/me shows the name typed, as for a real account
)

// Register creates a customer in onboarding, moves the session to the
// onboarding level and emails a verification code. It returns the challenge ID.
// If the email is already registered, the response is the same, and the real
// owner gets a "someone tried to register" email instead.
func (s *Service) Register(ctx context.Context, in RegisterInput, c Client) (uuid.UUID, error) {
	if err := s.captcha.Verify(ctx, in.CaptchaToken, c.IP); err != nil {
		if !errors.Is(err, captcha.ErrRejected) {
			slog.WarnContext(ctx, "captcha check could not run", "error", err.Error())
		}
		return uuid.Nil, errCaptcha
	}
	if fields := passwordProblems(in.Password, in.Email); fields != nil {
		return uuid.Nil, httpx.Validation(fields)
	}
	breached, err := s.breach.Breached(ctx, in.Password)
	if err != nil {
		// Deliberate availability choice: accept and record it.
		slog.WarnContext(ctx, "breached-password check unavailable; password accepted", "error", err.Error())
	}
	if breached {
		return uuid.Nil, errBreached
	}
	hash, err := crypto.HashPassword(in.Password) // both paths pay for the hash, so timing matches
	if err != nil {
		return uuid.Nil, err
	}

	user, err := s.createUser(ctx, in, hash)
	if errors.Is(err, errEmailTaken) {
		return s.registerExisting(ctx, in, c)
	}
	if err != nil {
		return uuid.Nil, err
	}
	if err := s.sessions.Login(ctx, session.Identity{UserID: user.ID, Role: "customer", Level: session.Onboarding}, c.IP, c.UserAgent); err != nil {
		return uuid.Nil, err
	}
	ch, err := s.issueVerification(ctx, user)
	if errors.Is(err, otp.ErrNotSent) {
		// The account exists now: answer like every other sign-up, so a retry
		// doesn't turn into a phantom. The user resends the code after 60 s.
		slog.ErrorContext(ctx, "send verification code", "error", err.Error())
		return ch.ID, nil
	}
	return ch.ID, err
}

// createUser inserts the customer with a fresh random customer ID, drawing a
// new one on the (rare) collision or if it happens to appear in the password.
func (s *Service) createUser(ctx context.Context, in RegisterInput, hash string) (store.User, error) {
	q := store.New(s.pool)
	for range 5 {
		customerID := "SB" + crypto.RandomDigits(8)
		if strings.Contains(in.Password, customerID) {
			continue // policy: the password must not contain the customer ID
		}
		u, err := q.CreateUser(ctx, store.CreateUserParams{
			CustomerID:   customerID,
			Role:         "customer",
			FullName:     in.FullName,
			Email:        in.Email,
			Mobile:       in.Mobile,
			PasswordHash: hash,
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
			if pgErr.ConstraintName == "users_email_key" {
				return store.User{}, errEmailTaken
			}
			continue // customer ID collision
		}
		return u, err
	}
	return store.User{}, errors.New("auth: could not allocate a customer ID")
}

// registerExisting answers a sign-up for an existing email exactly like a new
// one, and tells the real owner.
func (s *Service) registerExisting(ctx context.Context, in RegisterInput, c Client) (uuid.UUID, error) {
	if owner, err := store.New(s.pool).GetUserByEmail(ctx, in.Email); err != nil {
		slog.ErrorContext(ctx, "look up existing account for sign-up notice", "error", err.Error())
	} else if err := s.mailer.Send(ctx, uuid.NullUUID{UUID: owner.ID, Valid: true}, mail.RegistrationAttempt, owner.Email,
		map[string]string{"Name": owner.FullName}); err != nil {
		slog.ErrorContext(ctx, "send sign-up notice", "error", err.Error())
	}
	if err := s.sessions.Login(ctx, session.Identity{UserID: uuid.Nil, Role: "customer", Level: session.Onboarding}, c.IP, c.UserAgent); err != nil {
		return uuid.Nil, err
	}
	id := s.markPhantomSent(ctx)
	s.sessions.SetValue(ctx, phantomName, in.FullName)
	return id, nil
}

// VerifyEmail checks the emailed code and marks the email verified. It
// returns the customer ID, which the user signs in with.
func (s *Service) VerifyEmail(ctx context.Context, challengeID uuid.UUID, code string) (string, error) {
	userID := s.sessions.UserUUID(ctx)
	if userID == uuid.Nil {
		return "", s.phantomWrongCode(ctx, challengeID)
	}
	q := store.New(s.pool)
	u, err := q.GetUserByID(ctx, userID)
	if err != nil {
		return "", err
	}
	if err := s.otp.Verify(ctx, challengeID, u.ID, otp.VerifyEmail, verifyBinding(u.Email), code); err != nil {
		return "", otpError(err)
	}
	if err := q.MarkEmailVerified(ctx, u.ID); err != nil {
		return "", err
	}
	return u.CustomerID, nil
}

// ResendVerification emails a new code (at most one per 60 s, 5 per hour).
func (s *Service) ResendVerification(ctx context.Context) (uuid.UUID, error) {
	userID := s.sessions.UserUUID(ctx)
	if userID == uuid.Nil {
		return s.phantomResend(ctx)
	}
	u, err := store.New(s.pool).GetUserByID(ctx, userID)
	if err != nil {
		return uuid.Nil, err
	}
	if u.EmailVerifiedAt.Valid {
		return uuid.Nil, errAlreadyVerified
	}
	ch, err := s.issueVerification(ctx, u)
	return ch.ID, err
}

// EmailVerified reports whether the session's user has verified their email.
// A phantom session never has.
func (s *Service) EmailVerified(ctx context.Context) (bool, error) {
	userID := s.sessions.UserUUID(ctx)
	if userID == uuid.Nil {
		return false, nil
	}
	u, err := store.New(s.pool).GetUserByID(ctx, userID)
	if err != nil {
		return false, err
	}
	return u.EmailVerifiedAt.Valid, nil
}

// StartTOTP begins authenticator setup for the session's user (onboarding,
// email verified; the route guards ensure both).
func (s *Service) StartTOTP(ctx context.Context) (Enrolment, error) {
	u, err := store.New(s.pool).GetUserByID(ctx, s.sessions.UserUUID(ctx))
	if err != nil {
		return Enrolment{}, err
	}
	e, err := s.authn.Start(ctx, u.ID, u.CustomerID)
	if errors.Is(err, ErrAlreadyEnrolled) {
		return Enrolment{}, errTOTPEnrolled
	}
	return e, err
}

// ConfirmTOTP checks the first code and returns the recovery codes. On the
// re-enrolment path (a pre-2FA session after a staff reset) it also completes the
// login exactly like the authenticator step; the FullLogin is then non-nil.
func (s *Service) ConfirmTOTP(ctx context.Context, code, deviceCookie string, c Client) ([]string, *FullLogin, error) {
	userID := s.sessions.UserUUID(ctx)
	reenrol := s.sessions.Level(ctx) == session.Pre2FA
	codes, err := s.authn.Confirm(ctx, userID, code, func(q *store.Queries) error {
		e := audit.New(ctx, userID, s.sessions.Role(ctx), audit.Security, "authenticator_enrolled")
		e.TargetType, e.TargetID, e.Details = "user", userID.String(), map[string]string{"reenrolment": strconv.FormatBool(reenrol)}
		return audit.Append(ctx, q, s.auditKey, e)
	})
	switch {
	case errors.Is(err, ErrCodeRejected):
		return nil, nil, errBadTOTP
	case errors.Is(err, ErrAlreadyEnrolled):
		return nil, nil, errTOTPEnrolled
	case errors.Is(err, ErrEnrolmentNotStarted):
		return nil, nil, errTOTPNotStarted
	case err != nil:
		return nil, nil, err
	}
	if s.sessions.Level(ctx) != session.Pre2FA {
		return codes, nil, nil
	}
	u, err := store.New(s.pool).GetUserByID(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	s.sessions.SetValue(ctx, keyReenroll, "")
	login, err := s.completeLogin(ctx, u, uuid.NullUUID{}, deviceCookie, c)
	if err != nil {
		return nil, nil, err
	}
	return codes, &login, nil
}

// MayEnrol reports whether the session may use the authenticator setup
// routes: an onboarding session with a verified email, or a pre-2FA session
// whose re-enrolment email code was verified.
func (s *Service) MayEnrol(ctx context.Context) (bool, error) {
	switch s.sessions.Level(ctx) {
	case session.Onboarding:
		return s.EmailVerified(ctx)
	case session.Pre2FA:
		return s.sessions.Value(ctx, keyReenroll) == "verified", nil
	}
	return false, nil
}

// AuthenticatorConfirmed reports whether the session's user has a confirmed authenticator.
func (s *Service) AuthenticatorConfirmed(ctx context.Context) (bool, error) {
	return s.authenticatorConfirmed(ctx, s.sessions.UserUUID(ctx))
}

// SetPIN stores the onboarding PIN after the weak-pattern check, which needs the user's mobile.
func (s *Service) SetPIN(ctx context.Context, p string) error {
	u, err := store.New(s.pool).GetUserByID(ctx, s.sessions.UserUUID(ctx))
	if err != nil {
		return err
	}
	if pin.Weak(p, u.Mobile) {
		return pin.ErrWeak
	}
	return s.pins.Set(ctx, u.ID, p)
}

func (s *Service) issueVerification(ctx context.Context, u store.User) (otp.Challenge, error) {
	return s.otp.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName},
		otp.VerifyEmail, verifyBinding(u.Email), map[string]string{"CustomerID": u.CustomerID})
}

// verifyBinding ties the code to the address it was sent to.
func verifyBinding(email string) string { return "email:" + strings.ToLower(email) }

// passwordProblems applies the password policy (10–128 characters, must not
// contain the email). The breach check and the customer-ID rule run separately.
func passwordProblems(password, email string) map[string]string {
	if n := utf8.RuneCountInString(password); n < 10 || n > 128 {
		return map[string]string{"password": "Use 10 to 128 characters."} //nolint:gosec // G101: a field name and message, not a credential
	}
	if email != "" && strings.Contains(strings.ToLower(password), strings.ToLower(email)) {
		return map[string]string{"password": "Don't include your email address in your password."}
	}
	return nil
}

func otpError(err error) error {
	switch {
	case errors.Is(err, otp.ErrInvalid):
		return errBadCode
	case errors.Is(err, otp.ErrLocked):
		return errCodeLocked
	}
	return err
}

// ---- Phantom session behaviour (see phantomSentAt) ----

// markPhantomSent starts a new phantom "code" and returns its challenge ID.
func (s *Service) markPhantomSent(ctx context.Context) uuid.UUID {
	id := uuid.New()
	s.sessions.SetValue(ctx, phantomSentAt, strconv.FormatInt(time.Now().Unix(), 10))
	s.sessions.SetValue(ctx, phantomAttempts, "0")
	s.sessions.SetValue(ctx, phantomCode, id.String())
	return id
}

// phantomWrongCode answers a code for a phantom session. Like a real
// account, only guesses at the current challenge count towards the lock: any
// other challenge ID matches nothing and is always just "wrong".
func (s *Service) phantomWrongCode(ctx context.Context, challengeID uuid.UUID) error {
	if challengeID.String() != s.sessions.Value(ctx, phantomCode) {
		return errBadCode
	}
	n, _ := strconv.Atoi(s.sessions.Value(ctx, phantomAttempts))
	n++
	s.sessions.SetValue(ctx, phantomAttempts, strconv.Itoa(n))
	if n >= 3 {
		return errCodeLocked
	}
	return errBadCode
}

func (s *Service) phantomResend(ctx context.Context) (uuid.UUID, error) {
	sent, _ := strconv.ParseInt(s.sessions.Value(ctx, phantomSentAt), 10, 64)
	if wait := time.Until(time.Unix(sent, 0).Add(time.Minute)); wait > 0 {
		return uuid.Nil, httpx.RateLimited(wait)
	}
	return s.markPhantomSent(ctx), nil
}
