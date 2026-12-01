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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"securebank/internal/audit"
	"securebank/internal/mail"
	"securebank/internal/otp"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/session"
	"securebank/internal/store"
)

// Login policy (CAPTCHA after 3 failures in 15 minutes, 15-minute
// lock after 5). Wrong authenticator codes count as failures too, so a stolen
// password cannot buy unlimited guesses at the second factor.
const (
	captchaAfter = 3
	lockDuration = 15 * time.Minute
)

// Next steps returned by POST /auth/login.
const (
	NextTOTP       = "totp"
	NextTOTPEnroll = "totp_enroll" // authenticator reset by staff: email OTP, then re-enrolment
	NextOnboarding = "onboarding"  // resume an unfinished sign-up
)

// Session values used between the login steps.
const (
	keyAfter2FA = "after_2fa" // the level the second factor leads to: "full" or "onboarding"
	keyReenroll = "reenroll"  // "pending" until the login_reenroll email code is verified, then "verified"
	// The sign-in before this session's, for GET /auth/me (RFC 3339 and IP; unset if none).
	keyPreviousAt = "previous_login_at"
	keyPreviousIP = "previous_login_ip"
)

var (
	errBadLogin = &httpx.Error{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "Invalid Customer ID or password."}
	// After the 3rd failure the client must show the CAPTCHA for the next try.
	errBadLoginCaptcha = &httpx.Error{Status: http.StatusUnauthorized, Code: "captcha_required", Message: "Invalid Customer ID or password."}
	errCaptchaRequired = &httpx.Error{Status: http.StatusUnauthorized, Code: "captcha_required", Message: "Complete the CAPTCHA check and try again."}
	errBadSecondCode   = httpx.Validation(map[string]string{"code": "That code is incorrect. Use the newest code from your app."})
	errBadRecoveryCode = httpx.Validation(map[string]string{"recovery_code": "That recovery code is incorrect or already used."})
	errNoReenrolment   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This step isn't needed for your sign-in."}
	errReenrolFirst    = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Verify the code we emailed you, then set up your authenticator app."}
)

var ist = time.FixedZone("IST", 5*3600+30*60) // India has no daylight saving

func istTime(t time.Time) string { return t.In(ist).Format("2 Jan 2006, 3:04 PM") + " IST" }

func errLocked(until time.Time) *httpx.Error {
	return &httpx.Error{Status: http.StatusLocked, Code: "locked",
		Message:    "Too many failed sign-in attempts. Try again after " + istTime(until) + ".",
		RetryAfter: time.Until(until)}
}

// LoginInput is a validated sign-in form.
type LoginInput struct {
	CustomerID, Password, CaptchaToken string
}

// LoginResult says what the client does next.
type LoginResult struct {
	Next        string
	ChallengeID uuid.UUID // set for NextTOTPEnroll
}

// FullLogin is the outcome of the last login step.
type FullLogin struct {
	User         store.User
	PreviousAt   time.Time // zero when this is the first sign-in
	PreviousIP   netip.Addr
	NewDevice    bool
	DeviceCookie string // set when the browser needs a (new or refreshed) device cookie
}

// attempt is a failure recorded provisionally before the credential is checked.
type attempt struct{ eventID uuid.UUID }

// beginAttempt runs under a per-customer-ID lock: it refuses a locked ID (423)
// or a missing CAPTCHA (401 captcha_required), else records the attempt as a
// failure up front, so simultaneous guesses are all counted before any is
// checked. Unknown customer IDs go through exactly the same steps.
func (s *Service) beginAttempt(ctx context.Context, customerID string, userID uuid.NullUUID, c Client, failure string, captchaOK bool) (attempt, error) {
	var a attempt
	var refusal error
	err := db.WithTx(ctx, s.pool, func(q *store.Queries) error {
		if err := q.LockLoginAttempts(ctx, customerID); err != nil {
			return err
		}
		st, err := q.LoginFailures(ctx, customerID)
		if err != nil {
			return err
		}
		outcome := failure
		if until, locked := lockedUntil(st); locked {
			outcome, refusal = "locked", errLocked(until)
		} else if st.Recent >= captchaAfter && !captchaOK {
			outcome, refusal = "captcha_failed", errCaptchaRequired
		}
		a.eventID, err = q.InsertLoginEvent(ctx, store.InsertLoginEventParams{
			UserID: userID, CustomerIDAttempted: customerID, Ip: c.IP, UserAgent: truncate(c.UserAgent, 256), Outcome: outcome,
		})
		if err != nil || refusal == nil {
			return err
		}
		reason := "locked"
		if outcome == "captcha_failed" {
			reason = "captcha_required"
		}
		return audit.Append(ctx, q, s.auditKey, loginEvent(ctx, "login_refused", customerID, map[string]string{"reason": reason, "step": step(failure)}))
	})
	if err != nil {
		return attempt{}, err
	}
	return a, refusal
}

// afterFailure reports the state after a recorded failure. When this failure
// started a lock, the real owner (if any) is emailed in the background, so the
// response takes the same time whether or not the account exists.
func (s *Service) afterFailure(ctx context.Context, customerID string, owner *store.User, failure string) (until time.Time, locked bool, recent int32, err error) {
	st, err := store.New(s.pool).LoginFailures(ctx, customerID)
	if err != nil {
		return time.Time{}, false, 0, err
	}
	until, locked = lockedUntil(st)
	// Audited the same way for unknown customer IDs, so this costs the same.
	err = db.WithTx(ctx, s.pool, func(q *store.Queries) error {
		details := map[string]string{"reason": failure, "step": step(failure), "recent_failures": strconv.Itoa(int(st.Recent))}
		if err := audit.Append(ctx, q, s.auditKey, loginEvent(ctx, "login_failed", customerID, details)); err != nil || !locked {
			return err
		}
		return audit.Append(ctx, q, s.auditKey, loginEvent(ctx, "login_locked", customerID, map[string]string{"until": until.UTC().Format(time.RFC3339)}))
	})
	if err != nil {
		return time.Time{}, false, 0, err
	}
	if locked && owner != nil {
		u := *owner
		s.background(ctx, func(ctx context.Context) {
			if err := s.mailer.Send(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}, mail.AccountLocked, u.Email,
				map[string]string{"Name": u.FullName, "Until": istTime(until)}); err != nil {
				slog.ErrorContext(ctx, "send account-locked email", "error", err.Error())
			}
		})
	}
	return until, locked, st.Recent, nil
}

func lockedUntil(st store.LoginFailuresRow) (time.Time, bool) {
	if !st.LockedFrom.Valid {
		return time.Time{}, false
	}
	until := st.LockedFrom.Time.Add(lockDuration)
	return until, time.Now().Before(until)
}

// background runs fn after the response, detached from the request's
// cancellation. Used only where waiting would leak information by timing.
func (s *Service) background(ctx context.Context, fn func(context.Context)) {
	ctx = context.WithoutCancel(ctx)
	go fn(ctx)
}

// Login checks the customer ID and password. It always runs one Argon2id
// verify, against a dummy hash for unknown IDs, so the answer and its timing
// are the same whether or not the account exists.
func (s *Service) Login(ctx context.Context, in LoginInput, c Client) (LoginResult, error) {
	captchaOK := in.CaptchaToken != "" && s.captcha.Verify(ctx, in.CaptchaToken, c.IP) == nil

	q := store.New(s.pool)
	u, err := q.GetUserByCustomerID(ctx, in.CustomerID)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return LoginResult{}, err
	}
	var owner *store.User
	var userID uuid.NullUUID
	hash := s.dummyHash
	if found {
		owner, userID, hash = &u, uuid.NullUUID{UUID: u.ID, Valid: true}, u.PasswordHash
	}

	a, err := s.beginAttempt(ctx, in.CustomerID, userID, c, "bad_password", captchaOK)
	if err != nil {
		return LoginResult{}, err
	}
	ok, err := crypto.VerifyPassword(in.Password, hash)
	if err != nil {
		return LoginResult{}, err
	}
	if !found || !ok || u.Status == "closed" {
		until, locked, recent, err := s.afterFailure(ctx, in.CustomerID, owner, "bad_password")
		switch {
		case err != nil:
			return LoginResult{}, err
		case locked:
			return LoginResult{}, errLocked(until)
		case recent >= captchaAfter:
			return LoginResult{}, errBadLoginCaptcha
		}
		return LoginResult{}, errBadLogin
	}
	return s.passwordAccepted(ctx, u, a, c)
}

// passwordAccepted decides the second step. The provisional failure is
// dropped: the second factor (or onboarding) settles the outcome.
func (s *Service) passwordAccepted(ctx context.Context, u store.User, a attempt, c Client) (LoginResult, error) {
	q := store.New(s.pool)
	hasTOTP, err := s.authenticatorConfirmed(ctx, u.ID)
	if err != nil {
		return LoginResult{}, err
	}
	onboarding := u.Status == "onboarding" || u.Status == "pending_kyc"

	if onboarding && !hasTOTP { // the password alone resumes sign-up
		if err := s.loginSucceeded(ctx, u, uuid.NullUUID{UUID: a.eventID, Valid: true}, c, "onboarding"); err != nil {
			return LoginResult{}, err
		}
		err := s.sessions.Login(ctx, session.Identity{UserID: u.ID, Role: u.Role, Level: session.Onboarding}, c.IP, c.UserAgent)
		return LoginResult{Next: NextOnboarding}, err
	}
	if err := q.DeleteLoginEvent(ctx, a.eventID); err != nil {
		return LoginResult{}, err
	}
	if err := s.sessions.Login(ctx, session.Identity{UserID: u.ID, Role: u.Role, Level: session.Pre2FA}, c.IP, c.UserAgent); err != nil {
		return LoginResult{}, err
	}
	after := "full"
	if onboarding {
		after = "onboarding" // the authenticator leads back to onboarding
	}
	s.sessions.SetValue(ctx, keyAfter2FA, after)
	if hasTOTP {
		s.sessions.SetValue(ctx, keyReenroll, "") // a re-enrolment begun earlier in this browser was finished elsewhere
		return LoginResult{Next: NextTOTP}, nil
	}

	// Authenticator reset by staff: email code first, then re-enrolment.
	s.sessions.SetValue(ctx, keyReenroll, "pending")
	ch, err := s.otp.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName},
		otp.LoginReenroll, reenrolBinding(u.ID), nil)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Next: NextTOTPEnroll, ChallengeID: ch.ID}, nil
}

// LoginSecondFactor checks an authenticator code or a recovery code (exactly
// one) and completes the login.
func (s *Service) LoginSecondFactor(ctx context.Context, code, recoveryCode, deviceCookie string, c Client) (FullLogin, error) {
	if s.sessions.Value(ctx, keyReenroll) != "" {
		return FullLogin{}, errReenrolFirst
	}
	u, err := store.New(s.pool).GetUserByID(ctx, s.sessions.UserUUID(ctx))
	if err != nil {
		return FullLogin{}, err
	}
	a, err := s.beginAttempt(ctx, u.CustomerID, uuid.NullUUID{UUID: u.ID, Valid: true}, c, "bad_totp", true)
	if err != nil {
		var e *httpx.Error
		if errors.As(err, &e) && e.Status == http.StatusLocked {
			_ = s.sessions.Logout(ctx) // a locked account's half-finished sign-in ends here
		}
		return FullLogin{}, err
	}

	rejected := errBadSecondCode
	if code != "" {
		err = s.authn.Check(ctx, u.ID, code)
	} else {
		rejected = errBadRecoveryCode
		err = s.authn.UseRecoveryCode(ctx, u.ID, recoveryCode)
	}
	if errors.Is(err, ErrCodeRejected) {
		until, locked, _, ferr := s.afterFailure(ctx, u.CustomerID, &u, "bad_totp")
		if ferr != nil {
			return FullLogin{}, ferr
		}
		if locked {
			_ = s.sessions.Logout(ctx)
			return FullLogin{}, errLocked(until)
		}
		return FullLogin{}, rejected
	}
	if errors.Is(err, ErrNoAuthenticator) {
		// Staff reset the authenticator after the password step: not the
		// user's failure. This sign-in ends; the next one re-enrols (totp_enroll).
		if err := store.New(s.pool).DeleteLoginEvent(ctx, a.eventID); err != nil {
			return FullLogin{}, err
		}
		if err := s.sessions.Logout(ctx); err != nil {
			return FullLogin{}, err
		}
		return FullLogin{}, httpx.ErrUnauthenticated
	}
	if err != nil {
		return FullLogin{}, err
	}
	return s.completeLogin(ctx, u, uuid.NullUUID{UUID: a.eventID, Valid: true}, deviceCookie, c)
}

// LoginVerifyEmail checks the login_reenroll email code; afterwards the
// pre-2FA session may re-enrol an authenticator.
func (s *Service) LoginVerifyEmail(ctx context.Context, challengeID uuid.UUID, code string) error {
	if s.sessions.Value(ctx, keyReenroll) != "pending" {
		return errNoReenrolment
	}
	userID := s.sessions.UserUUID(ctx)
	if err := s.otp.Verify(ctx, challengeID, userID, otp.LoginReenroll, reenrolBinding(userID), code); err != nil {
		return otpError(err)
	}
	s.sessions.SetValue(ctx, keyReenroll, "verified")
	return nil
}

func reenrolBinding(userID uuid.UUID) string { return "reenroll:" + userID.String() }

// completeLogin finishes a sign-in: it records the success, and for a full
// login recognises or registers the device, raises the session (new ID, one
// session per user) and sends the new-device alert.
func (s *Service) completeLogin(ctx context.Context, u store.User, eventID uuid.NullUUID, deviceCookie string, c Client) (FullLogin, error) {
	q := store.New(s.pool)
	out := FullLogin{User: u}
	prev, err := q.PreviousLogin(ctx, uuid.NullUUID{UUID: u.ID, Valid: true})
	switch {
	case err == nil:
		out.PreviousAt, out.PreviousIP = prev.CreatedAt.Time, prev.Ip
	case !errors.Is(err, pgx.ErrNoRows):
		return FullLogin{}, err
	}
	level := "full"
	if s.sessions.Value(ctx, keyAfter2FA) == "onboarding" {
		level = "onboarding"
	}
	if err := s.loginSucceeded(ctx, u, eventID, c, level); err != nil {
		return FullLogin{}, err
	}

	if s.sessions.Value(ctx, keyAfter2FA) == "onboarding" {
		err := s.sessions.Login(ctx, session.Identity{UserID: u.ID, Role: u.Role, Level: session.Onboarding}, c.IP, c.UserAgent)
		return out, err
	}

	deviceID, isNew, cookie, err := s.recogniseDevice(ctx, u.ID, deviceCookie, c.UserAgent)
	if err != nil {
		return FullLogin{}, err
	}
	out.NewDevice, out.DeviceCookie = isNew, cookie
	if err := s.sessions.Login(ctx, session.Identity{UserID: u.ID, Role: u.Role, Level: session.Full,
		DeviceID: uuid.NullUUID{UUID: deviceID, Valid: true}}, c.IP, c.UserAgent); err != nil {
		return FullLogin{}, err
	}
	s.rememberPrevious(ctx, out)
	if isNew {
		if err := s.mailer.Send(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}, mail.NewDeviceLogin, u.Email, map[string]string{
			"Name": u.FullName, "Device": deviceLabel(c.UserAgent), "IP": c.IP.String(), "Time": istTime(time.Now()),
		}); err != nil {
			slog.ErrorContext(ctx, "send new-device email", "error", err.Error()) // the login itself succeeded
		}
	}
	return out, nil
}

// rememberPrevious keeps the sign-in before this one in the (just renewed)
// session, so GET /auth/me can show it for the whole session.
func (s *Service) rememberPrevious(ctx context.Context, l FullLogin) {
	if l.PreviousAt.IsZero() {
		return
	}
	s.sessions.SetValue(ctx, keyPreviousAt, l.PreviousAt.UTC().Format(time.RFC3339))
	s.sessions.SetValue(ctx, keyPreviousIP, l.PreviousIP.String())
}

// recogniseDevice matches the browser's device cookie to one of the user's
// devices. The cookie is a random token; only its HMAC is stored, so a
// database leak reveals no usable cookie and a device can be revoked.
func (s *Service) recogniseDevice(ctx context.Context, userID uuid.UUID, cookie, userAgent string) (id uuid.UUID, isNew bool, setCookie string, err error) {
	q := store.New(s.pool)
	if cookie != "" && len(cookie) <= 64 {
		id, err := q.FindDevice(ctx, store.FindDeviceParams{UserID: userID, CookieHash: s.deviceHash(cookie)})
		if err == nil {
			return id, false, cookie, q.TouchDevice(ctx, id) // re-sent to extend its lifetime
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, false, "", err
		}
	}
	token := base64.RawURLEncoding.EncodeToString(crypto.RandomBytes(32))
	id, err = q.InsertDevice(ctx, store.InsertDeviceParams{UserID: userID, CookieHash: s.deviceHash(token), Label: deviceLabel(userAgent)})
	return id, true, token, err
}

func (s *Service) deviceHash(token string) []byte {
	return crypto.MAC(s.deviceKey, []byte("device:"+token))
}

// deviceLabel names a browser for emails and the devices list, e.g. "Chrome on macOS".
func deviceLabel(ua string) string {
	browser := "Unknown browser"
	for _, b := range []struct{ marker, name string }{
		{"Edg/", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"},
	} {
		if strings.Contains(ua, b.marker) {
			browser = b.name
			break
		}
	}
	// Order matters: iPhones claim "like Mac OS X", Android and ChromeOS claim Linux.
	for _, o := range []struct{ marker, name string }{
		{"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Android", "Android"}, {"CrOS", "ChromeOS"},
		{"Windows", "Windows"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"},
	} {
		if strings.Contains(ua, o.marker) {
			return browser + " on " + o.name
		}
	}
	return browser
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Service) authenticatorConfirmed(ctx context.Context, userID uuid.UUID) (bool, error) {
	cred, err := store.New(s.pool).GetTOTP(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return cred.ConfirmedAt.Valid, nil
}

// ---- GET /auth/me ----

// Me describes the current session for the frontend's routing.
type Me struct {
	CustomerID     string // empty until the email is verified
	FullName       string
	Role           string
	Status         string
	AuthLevel      session.Level
	OnboardingStep string // empty when onboarding is finished
	IdleExpiresAt  time.Time
	AbsoluteExpiry time.Time
	PreviousAt     string // RFC 3339; empty when this session didn't come from a sign-in, or it's the first
	PreviousIP     string
}

// Onboarding steps, in order.
const (
	StepVerifyEmail = "verify_email"
	StepTOTPSetup   = "totp_setup"
	StepPINSetup    = "pin_setup"
	StepKYC         = "kyc"
	StepKYCPending  = "kyc_pending"
)

// Me reports who is signed in and, during onboarding, the next step. A
// phantom sign-up session (see phantomSentAt) looks like a new account that
// has not verified its email.
func (s *Service) Me(ctx context.Context) (Me, error) {
	m := Me{AuthLevel: s.sessions.Level(ctx), IdleExpiresAt: s.sessions.IdleExpiry(ctx), AbsoluteExpiry: s.sessions.AbsoluteExpiry(ctx),
		PreviousAt: s.sessions.Value(ctx, keyPreviousAt), PreviousIP: s.sessions.Value(ctx, keyPreviousIP)}
	userID := s.sessions.UserUUID(ctx)
	if userID == uuid.Nil {
		m.FullName, m.Role, m.Status, m.OnboardingStep = s.sessions.Value(ctx, phantomName), "customer", "onboarding", StepVerifyEmail
		return m, nil
	}
	u, err := store.New(s.pool).GetUserByID(ctx, userID)
	if err != nil {
		return Me{}, err
	}
	m.FullName, m.Role, m.Status = u.FullName, u.Role, u.Status
	if u.EmailVerifiedAt.Valid {
		m.CustomerID = u.CustomerID
	}
	if u.Status != "onboarding" && u.Status != "pending_kyc" {
		return m, nil
	}
	step, err := s.onboardingStep(ctx, u)
	m.OnboardingStep = step
	return m, err
}

func (s *Service) onboardingStep(ctx context.Context, u store.User) (string, error) {
	if !u.EmailVerifiedAt.Valid {
		return StepVerifyEmail, nil
	}
	if ok, err := s.authenticatorConfirmed(ctx, u.ID); err != nil || !ok {
		return StepTOTPSetup, err
	}
	if ok, err := s.pins.Exists(ctx, u.ID); err != nil || !ok {
		return StepPINSetup, err
	}
	if u.Status == "pending_kyc" {
		return StepKYCPending, nil
	}
	return StepKYC, nil
}

// Status is GET /onboarding/status: the next step and the latest KYC review.
type Status struct {
	Step         string // an onboarding step, or "done" once the account is set up
	KYCStatus    string // none, pending, approved or rejected
	RejectReason string
}

// OnboardingStatus is what the pending screen polls (every 30 s).
func (s *Service) OnboardingStatus(ctx context.Context) (Status, error) {
	m, err := s.Me(ctx)
	if err != nil {
		return Status{}, err
	}
	st := Status{Step: m.OnboardingStep, KYCStatus: "none"}
	if st.Step == "" {
		st.Step = "done"
	}
	userID := s.sessions.UserUUID(ctx)
	if userID == uuid.Nil {
		return st, nil // a phantom sign-up has uploaded nothing, like a new account
	}
	k, err := store.New(s.pool).LatestKYC(ctx, userID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return Status{}, err
	default:
		st.KYCStatus, st.RejectReason = k.Status, k.RejectReason.String
	}
	return st, nil
}

// loginSucceeded records the sign-in as a success (the provisional failure
// row, or a new row) and audits it, in one transaction.
func (s *Service) loginSucceeded(ctx context.Context, u store.User, eventID uuid.NullUUID, c Client, level string) error {
	return db.WithTx(ctx, s.pool, func(q *store.Queries) error {
		var err error
		if eventID.Valid {
			err = q.SetLoginEventOutcome(ctx, store.SetLoginEventOutcomeParams{ID: eventID.UUID, Outcome: "success"})
		} else {
			_, err = q.InsertLoginEvent(ctx, store.InsertLoginEventParams{UserID: uuid.NullUUID{UUID: u.ID, Valid: true},
				CustomerIDAttempted: u.CustomerID, Ip: c.IP, UserAgent: truncate(c.UserAgent, 256), Outcome: "success"})
		}
		if err != nil {
			return err
		}
		e := loginEvent(ctx, "login_succeeded", u.CustomerID, map[string]string{"level": level})
		e.ActorUserID, e.ActorRole = uuid.NullUUID{UUID: u.ID, Valid: true}, u.Role
		return audit.Append(ctx, q, s.auditKey, e)
	})
}

// loginEvent is a sign-in security event about the attempted customer ID. No
// actor: whoever typed the ID isn't known to be its owner.
func loginEvent(ctx context.Context, action, customerID string, details map[string]string) audit.Event {
	e := audit.New(ctx, uuid.Nil, "", audit.Security, action)
	e.TargetType, e.TargetID, e.Details = "customer_id", customerID, details
	return e
}

// step names the sign-in step a failure belongs to.
func step(failure string) string {
	if failure == "bad_totp" {
		return "second_factor"
	}
	return "password"
}
