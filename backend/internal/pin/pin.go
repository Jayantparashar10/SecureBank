// Package pin is the 6-digit transaction PIN: weak-pattern rules,
// peppered Argon2id storage and the 3-attempt lock.
package pin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
)

// MaxAttempts wrong PINs lock the PIN until it is reset in settings (authenticator + email OTP).
const MaxAttempts = 3

// Errors returned to the client. Transfers check errors.Is(err, ErrLocked) to cancel the transfer.
var (
	ErrLocked = &httpx.Error{Status: http.StatusLocked, Code: "locked",
		Message: "Your PIN is locked after 3 wrong attempts. Reset it in Settings with your authenticator and an email code."}
	ErrNotSet  = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Set your transaction PIN first."}
	ErrAlready = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Your PIN is already set. Change it in Settings."}
	ErrWeak    = httpx.Validation(map[string]string{"pin": "This PIN is too easy to guess. Avoid repeated or sequential digits and your mobile number."})
	errFormat  = httpx.Validation(map[string]string{"pin": "Enter a 6-digit PIN."})
)

var sixDigits = regexp.MustCompile(`^[0-9]{6}$`)

// Weak reports whether pin is an easily guessed pattern for a user with this mobile.
func Weak(pin, mobile string) bool {
	if !sixDigits.MatchString(pin) {
		return true
	}
	if pin[:2] == pin[2:4] && pin[2:4] == pin[4:] { // 121212, and 111111
		return true
	}
	if pin[:3] == pin[3:] { // 123123
		return true
	}
	if run(pin, 1) || run(pin, -1) { // 123456, 012345, 654321
		return true
	}
	return len(mobile) >= 6 && pin == mobile[len(mobile)-6:]
}

// run reports whether each digit is the previous one plus step.
func run(pin string, step int) bool {
	for i := 1; i < len(pin); i++ {
		if int(pin[i])-int(pin[i-1]) != step {
			return false
		}
	}
	return true
}

// Service stores and checks PINs.
type Service struct {
	pool   *pgxpool.Pool
	pepper []byte
}

// New takes PIN_PEPPER.
func New(pool *pgxpool.Pool, pepper []byte) *Service {
	return &Service{pool: pool, pepper: pepper}
}

// Set stores the user's first PIN. The caller has already checked Weak with the
// user's mobile, so the rule lives in one place for every caller.
func (s *Service) Set(ctx context.Context, userID uuid.UUID, pin string) error {
	if !sixDigits.MatchString(pin) {
		return errFormat
	}
	hash, err := crypto.HashPIN(s.pepper, pin)
	if err != nil {
		return err
	}
	n, err := store.New(s.pool).InsertPIN(ctx, store.InsertPINParams{UserID: userID, PinHash: hash})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAlready
	}
	return nil
}

// Hash peppers and hashes a new PIN, for callers that store it inside their
// own transaction (change and reset in settings). Check Weak first.
func (s *Service) Hash(pin string) (string, error) {
	if !sixDigits.MatchString(pin) {
		return "", errFormat
	}
	return crypto.HashPIN(s.pepper, pin)
}

// Locked reports whether 3 wrong PINs have locked the user's PIN.
func (s *Service) Locked(ctx context.Context, userID uuid.UUID) (bool, error) {
	n, err := store.New(s.pool).PINFailedCount(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotSet
	}
	return n >= MaxAttempts, err
}

// Exists reports whether the user has set a PIN.
func (s *Service) Exists(ctx context.Context, userID uuid.UUID) (bool, error) {
	return store.New(s.pool).PINExists(ctx, userID)
}

// Verify checks the PIN. A wrong PIN returns a 422 naming the attempts left;
// the third wrong one returns ErrLocked (423), and so does every try after it.
// It uses its own connections: never call it inside a transaction.
func (s *Service) Verify(ctx context.Context, userID uuid.UUID, pin string) error {
	q := store.New(s.pool)
	row, err := q.ReservePINAttempt(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		exists, err := q.PINExists(ctx, userID)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotSet
		}
		return ErrLocked
	}
	if err != nil {
		return err
	}
	ok, err := crypto.VerifyPIN(s.pepper, pin, row.PinHash)
	if err != nil {
		return err
	}
	if ok {
		return q.ClearPINAttempts(ctx, userID)
	}
	left := MaxAttempts - int(row.FailedCount)
	if left <= 0 {
		return ErrLocked
	}
	word := "attempts"
	if left == 1 {
		word = "attempt"
	}
	return httpx.Validation(map[string]string{"pin": fmt.Sprintf("Incorrect PIN. %d %s left.", left, word)})
}
