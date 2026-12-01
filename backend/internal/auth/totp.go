package auth

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"image/png"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/store"
)

const (
	totpPeriod        = 30
	recoveryCodeCount = 10
	totpRecordType    = "totp_credentials" // associated data: a secret moved to another row fails to decrypt
)

// Authenticator errors. Callers map them to HTTP responses.
var (
	ErrCodeRejected        = errors.New("auth: authenticator or recovery code rejected")
	ErrNoAuthenticator     = errors.New("auth: no confirmed authenticator")
	ErrAlreadyEnrolled     = errors.New("auth: authenticator already confirmed")
	ErrEnrolmentNotStarted = errors.New("auth: enrolment not started")
)

// Authenticator manages TOTP secrets and recovery codes.
type Authenticator struct {
	pool     *pgxpool.Pool
	cipher   *crypto.Cipher
	tokenKey []byte
	now      func() time.Time
}

// NewAuthenticator takes the DATA_ENCRYPTION_KEY cipher and TOKEN_HMAC_KEY.
func NewAuthenticator(pool *pgxpool.Pool, cipher *crypto.Cipher, tokenKey []byte) *Authenticator {
	return &Authenticator{pool: pool, cipher: cipher, tokenKey: tokenKey, now: time.Now}
}

// Enrolment is shown to the user once, to set up their app.
type Enrolment struct {
	QRPNGBase64 string
	ManualKey   string
}

// Start creates (or, before confirmation, replaces) the user's secret and
// returns it as a QR code and manual key. A confirmed secret is never
// returned again: ErrAlreadyEnrolled.
func (a *Authenticator) Start(ctx context.Context, userID uuid.UUID, customerID string) (Enrolment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "SecureBank",
		AccountName: customerID,
		Period:      totpPeriod,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1, // what authenticator apps expect
	})
	if err != nil {
		return Enrolment{}, err
	}
	img, err := key.Image(240, 240)
	if err != nil {
		return Enrolment{}, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return Enrolment{}, err
	}

	n, err := store.New(a.pool).UpsertPendingTOTP(ctx, store.UpsertPendingTOTPParams{
		UserID:    userID,
		SecretEnc: a.cipher.Encrypt([]byte(key.Secret()), totpRecordType, userID.String()),
	})
	if err != nil {
		return Enrolment{}, err
	}
	if n == 0 {
		return Enrolment{}, ErrAlreadyEnrolled
	}
	return Enrolment{QRPNGBase64: base64.StdEncoding.EncodeToString(buf.Bytes()), ManualKey: key.Secret()}, nil
}

// Confirm checks the first code from the app, marks the secret confirmed and
// returns 10 fresh recovery codes (shown once; only their HMACs are stored).
// inTx (if set) runs in the same transaction, for the audit entry.
func (a *Authenticator) Confirm(ctx context.Context, userID uuid.UUID, code string, inTx func(q *store.Queries) error) ([]string, error) {
	cred, err := store.New(a.pool).GetTOTP(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrEnrolmentNotStarted
	}
	if err != nil {
		return nil, err
	}
	if cred.ConfirmedAt.Valid {
		return nil, ErrAlreadyEnrolled
	}
	step, err := a.matchStep(cred, code)
	if err != nil {
		return nil, err
	}

	codes := make([]string, recoveryCodeCount)
	err = db.WithTx(ctx, a.pool, func(q *store.Queries) error {
		n, err := q.ConfirmTOTP(ctx, store.ConfirmTOTPParams{UserID: userID, Step: step})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrCodeRejected // a concurrent confirm won, or the secret was restarted
		}
		if err := a.replaceRecoveryCodes(ctx, q, userID, codes); err != nil || inTx == nil {
			return err
		}
		return inTx(q)
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// Check accepts a code from the user's confirmed authenticator. Each 30 s
// step works once: a replayed code fails, even inside its window.
func (a *Authenticator) Check(ctx context.Context, userID uuid.UUID, code string) error {
	q := store.New(a.pool)
	cred, err := q.GetTOTP(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !cred.ConfirmedAt.Valid) {
		return ErrNoAuthenticator
	}
	if err != nil {
		return err
	}
	step, err := a.matchStep(cred, code)
	if err != nil {
		return err
	}
	// The replay guard is the WHERE clause, so two concurrent uses of one code
	// cannot both pass.
	n, err := q.UseTOTPStep(ctx, store.UseTOTPStepParams{UserID: userID, Step: step})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrCodeRejected
	}
	return nil
}

// UseRecoveryCode consumes one of the user's recovery codes. Each works once.
func (a *Authenticator) UseRecoveryCode(ctx context.Context, userID uuid.UUID, code string) error {
	norm, ok := normalizeRecoveryCode(code)
	if !ok {
		return ErrCodeRejected
	}
	n, err := store.New(a.pool).UseRecoveryCode(ctx, store.UseRecoveryCodeParams{UserID: userID, CodeHash: a.recoveryHash(norm)})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrCodeRejected
	}
	return nil
}

// matchStep finds the 30 s step (previous, current or next) the code belongs
// to, skipping any step at or before the last accepted one.
func (a *Authenticator) matchStep(cred store.TotpCredential, code string) (int64, error) {
	secret, err := a.cipher.Decrypt(cred.SecretEnc, totpRecordType, cred.UserID.String())
	if err != nil {
		return 0, err
	}
	now := a.now().UTC()
	for _, off := range []int64{-1, 0, 1} {
		t := now.Add(time.Duration(off*totpPeriod) * time.Second)
		step := t.Unix() / totpPeriod
		if step <= cred.LastUsedStep {
			continue
		}
		ok, err := totp.ValidateCustom(code, string(secret), t, totp.ValidateOpts{
			Period: totpPeriod, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && ok {
			return step, nil
		}
	}
	return 0, ErrCodeRejected
}

// replaceRecoveryCodes fills codes with new values and stores their HMACs,
// removing any earlier set.
func (a *Authenticator) replaceRecoveryCodes(ctx context.Context, q *store.Queries, userID uuid.UUID, codes []string) error {
	if err := q.DeleteRecoveryCodes(ctx, userID); err != nil {
		return err
	}
	for i := range codes {
		// 7 random bytes → 12 base32 characters; the first 10 carry 50 bits.
		raw := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(crypto.RandomBytes(7)))[:10]
		codes[i] = raw[:5] + "-" + raw[5:]
		if err := q.InsertRecoveryCode(ctx, store.InsertRecoveryCodeParams{UserID: userID, CodeHash: a.recoveryHash(raw)}); err != nil {
			return err
		}
	}
	return nil
}

func (a *Authenticator) recoveryHash(normalized string) []byte {
	return crypto.MAC(a.tokenKey, []byte("recovery:"+normalized)) // prefix: the key also hashes other tokens
}

// normalizeRecoveryCode ignores case, spaces and the dash, and requires 10
// base32 characters.
func normalizeRecoveryCode(code string) (string, bool) {
	s := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(s) != 10 {
		return "", false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return "", false
		}
	}
	return s, true
}
