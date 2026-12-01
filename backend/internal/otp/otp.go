// Package otp issues and verifies 6-digit email codes. Each code is bound to
// one user, one purpose and one context (for example a single transfer), is
// stored only as an HMAC, expires after 5 minutes, allows 3 guesses and works
// once.
//
// Issue and Verify manage their own database connections. Never call them
// while holding a transaction: the pool is small (5), and a request that holds
// one connection while waiting for another can deadlock the pool under load.
package otp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/mail"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
)

// Purpose is what a code authorizes. The set is closed; the database CHECK
// constraint holds the same list.
type Purpose string

const (
	VerifyEmail    Purpose = "verify_email"
	LoginReenroll  Purpose = "login_reenroll"
	ResetPassword  Purpose = "reset_password"
	ChangePassword Purpose = "change_password"
	ChangePIN      Purpose = "change_pin"
	PINReset       Purpose = "pin_reset"
	ChangeEmailOld Purpose = "change_email_old"
	ChangeEmailNew Purpose = "change_email_new"
	AddPayee       Purpose = "add_payee"
	Transfer       Purpose = "transfer"
)

// Each purpose's email. Settings-style purposes share one template and say
// what the code is for.
var purposes = map[Purpose]struct {
	template mail.Template
	action   string // SettingsOTP only
}{
	VerifyEmail:    {mail.VerifyEmail, ""},
	LoginReenroll:  {mail.SettingsOTP, "set up your authenticator app again"},
	ResetPassword:  {mail.PasswordReset, ""},
	ChangePassword: {mail.SettingsOTP, "change your password"},
	ChangePIN:      {mail.SettingsOTP, "change your Transaction PIN"},
	PINReset:       {mail.SettingsOTP, "reset your Transaction PIN"},
	ChangeEmailOld: {mail.SettingsOTP, "confirm changing your email address"},
	ChangeEmailNew: {mail.SettingsOTP, "confirm this new email address"},
	AddPayee:       {mail.PayeeOTP, ""},
	Transfer:       {mail.TransferOTP, ""},
}

const maxPerHour = 5 // OTP emails per user per rolling hour

var (
	// ErrInvalid covers a wrong, expired, used, unknown or wrongly bound code.
	// One error for all, so a guesser learns nothing.
	ErrInvalid = errors.New("the code is incorrect or has expired")
	// ErrLocked means all 3 guesses are used; the user must request a new code.
	ErrLocked = errors.New("too many wrong codes; request a new one")
	// ErrNotSent means the code was stored but its email failed. Issue then
	// still returns the challenge, so a caller that must answer the same way
	// whether or not an account exists (sign-up, forgot password) can.
	ErrNotSent = errors.New("otp: the code's email could not be sent")
)

// Mailer sends one templated email (mail.Sender in production).
type Mailer interface {
	Send(ctx context.Context, userID uuid.NullUUID, t mail.Template, to string, data map[string]string) error
}

// Service issues and verifies codes.
type Service struct {
	key    []byte // OTP_HMAC_KEY
	pool   *pgxpool.Pool
	mailer Mailer
}

// New returns a Service.
func New(key []byte, pool *pgxpool.Pool, mailer Mailer) *Service {
	return &Service{key: key, pool: pool, mailer: mailer}
}

// Recipient is who receives the code.
type Recipient struct {
	UserID uuid.UUID
	Email  string
	Name   string
}

// Challenge identifies an issued code. The ID goes to the client; the code
// itself exists only in the email.
type Challenge struct {
	ID        uuid.UUID
	ExpiresAt time.Time
}

// Issue creates a code for purpose, bound to bindTo (for a transfer: its ID,
// source, destination and amount), and emails it. It enforces 60 s between
// codes for the same purpose and 5 codes per user per hour (429 with
// Retry-After), and closes any older open code for the purpose. extra holds the
// template's other fields (e.g. Amount, Payee, Reference, CustomerID).
func (s *Service) Issue(ctx context.Context, to Recipient, purpose Purpose, bindTo string, extra map[string]string) (Challenge, error) {
	p, ok := purposes[purpose]
	if !ok {
		return Challenge{}, fmt.Errorf("otp: unknown purpose %q", purpose)
	}
	code := crypto.RandomDigits(6)
	ch := Challenge{ID: uuid.New()}

	err := db.WithTx(ctx, s.pool, func(q *store.Queries) error {
		if _, err := q.LockUserForOTP(ctx, to.UserID); err != nil {
			return err
		}
		lim, err := q.OTPIssueLimits(ctx, store.OTPIssueLimitsParams{UserID: to.UserID, Purpose: string(purpose)})
		if err != nil {
			return err
		}
		if lim.ResendWaitSeconds > 0 {
			return httpx.RateLimited(seconds(lim.ResendWaitSeconds))
		}
		if lim.LastHour >= maxPerHour {
			return httpx.RateLimited(seconds(lim.HourWaitSeconds))
		}
		if err := q.CloseOpenOTPs(ctx, store.CloseOpenOTPsParams{UserID: to.UserID, Purpose: string(purpose)}); err != nil {
			return err
		}
		expires, err := q.InsertOTP(ctx, store.InsertOTPParams{
			ID:          ch.ID,
			UserID:      to.UserID,
			Purpose:     string(purpose),
			ContextHash: s.contextHash(bindTo),
			CodeHash:    s.codeHash(ch.ID, code),
		})
		ch.ExpiresAt = expires.Time
		return err
	})
	if err != nil {
		return Challenge{}, err
	}

	// Sent after commit, so no connection is held during SMTP. If delivery
	// fails the code is unusable (nobody has it); the user can resend after 60 s.
	data := maps.Clone(extra)
	if data == nil {
		data = map[string]string{}
	}
	data["Name"], data["Code"] = to.Name, code
	if p.action != "" {
		data["Action"] = p.action
	}
	if err := s.mailer.Send(ctx, uuid.NullUUID{UUID: to.UserID, Valid: true}, p.template, to.Email, data); err != nil {
		return ch, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	return ch, nil
}

// Verify checks code against the challenge and, if it matches, uses it up.
// The challenge must belong to userID, be for purpose and be bound to bindTo.
// Each step commits on its own: a guess is counted before it is checked, so no
// caller rollback can undo it, and a matching code is consumed atomically.
func (s *Service) Verify(ctx context.Context, challengeID, userID uuid.UUID, purpose Purpose, bindTo, code string) error {
	q := store.New(s.pool)
	attempt, err := q.CountOTPAttempt(ctx, store.CountOTPAttemptParams{ID: challengeID, UserID: userID, Purpose: string(purpose)})
	if errors.Is(err, pgx.ErrNoRows) {
		locked, lerr := q.OTPOutOfAttempts(ctx, store.OTPOutOfAttemptsParams{ID: challengeID, UserID: userID, Purpose: string(purpose)})
		if lerr == nil && locked {
			return ErrLocked
		}
		if lerr != nil && !errors.Is(lerr, pgx.ErrNoRows) {
			return lerr
		}
		return ErrInvalid
	}
	if err != nil {
		return err
	}

	if !crypto.Equal(attempt.CodeHash, s.codeHash(challengeID, code)) {
		if attempt.Attempts >= 3 {
			return ErrLocked
		}
		return ErrInvalid
	}

	_, err = q.ConsumeOTP(ctx, store.ConsumeOTPParams{
		ID: challengeID, UserID: userID, Purpose: string(purpose), ContextHash: s.contextHash(bindTo),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalid // expired, already used (a concurrent verify won) or bound to something else
	}
	return err
}

// codeHash binds the code to its challenge, so equal codes on different
// challenges hash differently.
func (s *Service) codeHash(challengeID uuid.UUID, code string) []byte {
	return crypto.MAC(s.key, []byte(challengeID.String()+":"+code))
}

func (s *Service) contextHash(bindTo string) []byte {
	return crypto.MAC(s.key, []byte("context:"+bindTo))
}

func seconds(f float64) time.Duration {
	return time.Duration(math.Ceil(f)) * time.Second
}
