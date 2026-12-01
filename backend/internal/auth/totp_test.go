package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// codeAt computes the code an authenticator app would show at t.
func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// verifiedUser signs up and verifies the email, leaving the browser at the authenticator step.
func (e *env) verifiedUser(t *testing.T) (*browser, uuid.UUID) {
	t.Helper()
	b := e.browser(t)
	email := newEmail()
	ch, _ := b.register(form(email))
	if rec := b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": ch.String(), "otp": e.codeFor(t, email)}); rec.Code != http.StatusOK {
		t.Fatalf("verify email = %d %s", rec.Code, rec.Body.String())
	}
	var id uuid.UUID
	if err := e.pool.QueryRow(context.Background(), "SELECT id FROM users WHERE email = $1", email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return b, id
}

func (b *browser) startTOTP() (qr, key string) {
	b.t.Helper()
	rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil)
	var out struct {
		QR  string `json:"qr_png_base64"`
		Key string `json:"manual_key"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		b.t.Fatalf("totp start = %d %s", rec.Code, rec.Body.String())
	}
	return out.QR, out.Key
}

func (b *browser) confirmTOTP(code string) ([]string, int) {
	b.t.Helper()
	rec := b.send(http.MethodPost, "/api/onboarding/totp/confirm", map[string]string{"code": code})
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.RecoveryCodes, rec.Code
}

// enrolled returns a user with a confirmed authenticator, its secret and recovery codes.
func (e *env) enrolled(t *testing.T) (uuid.UUID, string, []string) {
	t.Helper()
	b, id := e.verifiedUser(t)
	_, key := b.startTOTP()
	codes, status := b.confirmTOTP(codeAt(t, key, time.Now()))
	if status != http.StatusOK {
		t.Fatalf("confirm = %d", status)
	}
	return id, key, codes
}

var recoveryFormat = regexp.MustCompile(`^[a-z2-7]{5}-[a-z2-7]{5}$`)

func TestEnrolmentShowsTheSecretOnceAndIssuesRecoveryCodes(t *testing.T) {
	e := newEnv(t)
	b, id := e.verifiedUser(t)
	qr, key := b.startTOTP()

	img, err := png.Decode(base64.NewDecoder(base64.StdEncoding, strings.NewReader(qr)))
	if err != nil || img.Bounds().Dx() != 240 {
		t.Fatalf("QR is not a 240 px PNG: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("manual key %q: want 32 base32 characters (160-bit secret)", key)
	}
	var enc []byte
	_ = e.pool.QueryRow(context.Background(), "SELECT secret_enc FROM totp_credentials WHERE user_id = $1", id).Scan(&enc)
	if !bytes.HasPrefix(enc, []byte("v1:")) || bytes.Contains(enc, []byte(key)) {
		t.Fatal("secret is not stored encrypted")
	}

	rec := b.send(http.MethodPost, "/api/onboarding/totp/confirm", map[string]string{"code": codeAt(t, key, time.Now())})
	var confirmed map[string]json.RawMessage
	var codes []string
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &confirmed) != nil || json.Unmarshal(confirmed["recovery_codes"], &codes) != nil || len(codes) != 10 {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := confirmed["sign_in"]; ok {
		t.Fatal("an onboarding confirm reported a sign-in")
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if !recoveryFormat.MatchString(c) || seen[c] {
			t.Fatalf("bad or repeated recovery code %q", c)
		}
		seen[c] = true
	}
	var stored int
	var leaked bool
	_ = e.pool.QueryRow(context.Background(), "SELECT count(*), bool_or(position($2::bytea in code_hash) > 0) FROM recovery_codes WHERE user_id = $1",
		id, []byte(strings.ReplaceAll(codes[0], "-", ""))).Scan(&stored, &leaked)
	if stored != 10 || leaked {
		t.Fatalf("%d recovery rows stored, plaintext present: %v", stored, leaked)
	}
	if got := e.auditTrail(t, id.String()); got != "authenticator_enrolled:" {
		t.Fatalf("audit %q, want the enrolment", got)
	}

	// The secret is never returned after confirmation.
	if rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), key) {
		t.Fatalf("start after confirm = %d %s, want 409 without the secret", rec.Code, rec.Body.String())
	}
	if _, status := b.confirmTOTP(codeAt(t, key, time.Now().Add(30*time.Second))); status != http.StatusConflict {
		t.Fatalf("second confirm = %d, want 409", status)
	}
}

func TestConfirmRejectsWrongCodesAndNeedsStart(t *testing.T) {
	e := newEnv(t)
	b, _ := e.verifiedUser(t)
	if _, status := b.confirmTOTP("123456"); status != http.StatusConflict {
		t.Fatalf("confirm before start = %d, want 409", status)
	}
	_, key := b.startTOTP()
	wrong := "000000"
	if codeAt(t, key, time.Now()) == wrong {
		wrong = "000001"
	}
	if _, status := b.confirmTOTP(wrong); status != http.StatusUnprocessableEntity {
		t.Fatalf("wrong code = %d, want 422", status)
	}
	if _, status := b.confirmTOTP(codeAt(t, key, time.Now().Add(-2*time.Minute))); status != http.StatusUnprocessableEntity {
		t.Fatalf("code from 2 minutes ago = %d, want 422", status)
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/totp/confirm", map[string]string{"code": "12345a"}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-numeric code = %d, want 422", rec.Code)
	}
}

func TestRestartBeforeConfirmReplacesTheSecret(t *testing.T) {
	e := newEnv(t)
	b, _ := e.verifiedUser(t)
	_, first := b.startTOTP()
	_, second := b.startTOTP()
	if first == second {
		t.Fatal("restart returned the same secret")
	}
	if _, status := b.confirmTOTP(codeAt(t, first, time.Now())); status != http.StatusUnprocessableEntity {
		t.Fatalf("old secret's code = %d, want 422", status)
	}
	if _, status := b.confirmTOTP(codeAt(t, second, time.Now())); status != http.StatusOK {
		t.Fatalf("new secret's code = %d, want 200", status)
	}
}

func TestAuthenticatorStepsNeedAnOnboardingSession(t *testing.T) {
	b := newEnv(t).browser(t) // anonymous
	for _, path := range []string{"/api/onboarding/totp/start", "/api/onboarding/totp/confirm"} {
		if rec := b.send(http.MethodPost, path, map[string]string{"code": "123456"}); rec.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s = %d, want 401", path, rec.Code)
		}
	}
}

func TestConcurrentConfirmsIssueOneSetOfCodes(t *testing.T) {
	e := newEnv(t)
	b, id := e.verifiedUser(t)
	_, key := b.startTOTP()
	code := codeAt(t, key, time.Now())

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.authn.Confirm(context.Background(), id, code, nil); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	var stored int
	_ = e.pool.QueryRow(context.Background(), "SELECT count(*) FROM recovery_codes WHERE user_id = $1", id).Scan(&stored)
	if wins.Load() != 1 || stored != 10 {
		t.Fatalf("%d confirms succeeded, %d codes stored; want 1 and 10", wins.Load(), stored)
	}
}

// The same code twice within 30 s fails.
func TestCodesCannotBeReplayed(t *testing.T) {
	e := newEnv(t)
	id, key, _ := e.enrolled(t)
	ctx := context.Background()
	now := time.Now().Add(10 * time.Minute) // clear of the step used to confirm
	e.authn.now = func() time.Time { return now }

	code := codeAt(t, key, now)
	if err := e.authn.Check(ctx, id, code); err != nil {
		t.Fatalf("fresh code: %v", err)
	}
	if err := e.authn.Check(ctx, id, code); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("same code again: %v, want rejected", err)
	}
	// The previous step's code is normally accepted (clock skew), but not once a newer step was used.
	if err := e.authn.Check(ctx, id, codeAt(t, key, now.Add(-30*time.Second))); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("older step after a newer one: %v, want rejected", err)
	}
	if err := e.authn.Check(ctx, id, codeAt(t, key, now.Add(30*time.Second))); err != nil {
		t.Fatalf("next step (skew 1): %v", err)
	}
}

func TestClockSkewIsOneStep(t *testing.T) {
	e := newEnv(t)
	id, key, _ := e.enrolled(t)
	now := time.Now().Add(10 * time.Minute)
	e.authn.now = func() time.Time { return now }
	ctx := context.Background()
	if err := e.authn.Check(ctx, id, codeAt(t, key, now.Add(-60*time.Second))); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("code two steps old: %v, want rejected", err)
	}
	if err := e.authn.Check(ctx, id, codeAt(t, key, now.Add(-30*time.Second))); err != nil {
		t.Fatalf("code one step old: %v, want accepted", err)
	}
	if err := e.authn.Check(ctx, id, codeAt(t, key, now.Add(90*time.Second))); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("code three steps ahead: %v, want rejected", err)
	}
}

func TestConcurrentUsesOfOneCodeLetOnlyOneThrough(t *testing.T) {
	e := newEnv(t)
	id, key, _ := e.enrolled(t)
	now := time.Now().Add(10 * time.Minute)
	e.authn.now = func() time.Time { return now }
	code := codeAt(t, key, now)

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.authn.Check(context.Background(), id, code) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent uses succeeded, want 1", wins.Load())
	}
}

func TestUnconfirmedOrMissingAuthenticatorFailsCheck(t *testing.T) {
	e := newEnv(t)
	b, id := e.verifiedUser(t)
	if err := e.authn.Check(context.Background(), id, "123456"); !errors.Is(err, ErrNoAuthenticator) {
		t.Fatalf("no authenticator: %v", err)
	}
	_, key := b.startTOTP()
	if err := e.authn.Check(context.Background(), id, codeAt(t, key, time.Now())); !errors.Is(err, ErrNoAuthenticator) {
		t.Fatalf("unconfirmed authenticator: %v", err)
	}
}

func TestSecretMovedToAnotherUserDoesNotDecrypt(t *testing.T) {
	e := newEnv(t)
	alice, aliceKey, _ := e.enrolled(t)
	bob, _, _ := e.enrolled(t)
	if _, err := e.pool.Exec(context.Background(),
		"UPDATE totp_credentials SET secret_enc = (SELECT secret_enc FROM totp_credentials WHERE user_id = $1), last_used_step = 0 WHERE user_id = $2",
		alice, bob); err != nil {
		t.Fatal(err)
	}
	err := e.authn.Check(context.Background(), bob, codeAt(t, aliceKey, time.Now().Add(10*time.Minute)))
	if err == nil || errors.Is(err, ErrCodeRejected) {
		t.Fatalf("Alice's secret under Bob's row: %v, want a decryption error", err)
	}
}

func TestRecoveryCodesWorkExactlyOnce(t *testing.T) {
	e := newEnv(t)
	id, _, codes := e.enrolled(t)
	other, _, otherCodes := e.enrolled(t)
	ctx := context.Background()

	for i, c := range codes {
		if i == 1 {
			c = " " + strings.ToUpper(c) + " " // typed in capitals with spaces
		}
		if err := e.authn.UseRecoveryCode(ctx, id, c); err != nil {
			t.Fatalf("code %d first use: %v", i, err)
		}
		if err := e.authn.UseRecoveryCode(ctx, id, c); !errors.Is(err, ErrCodeRejected) {
			t.Fatalf("code %d second use: %v, want rejected", i, err)
		}
	}
	if err := e.authn.UseRecoveryCode(ctx, id, otherCodes[0]); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("another user's code: %v, want rejected", err)
	}
	if err := e.authn.UseRecoveryCode(ctx, other, otherCodes[0]); err != nil {
		t.Fatalf("other user's own code: %v", err)
	}
	for _, bad := range []string{"", "abcde-fghi", "abcde-fghi1", "abcde-fghij-k", "00000-00000"} {
		if err := e.authn.UseRecoveryCode(ctx, id, bad); !errors.Is(err, ErrCodeRejected) {
			t.Fatalf("malformed %q: %v", bad, err)
		}
	}
}

func TestConcurrentUsesOfOneRecoveryCode(t *testing.T) {
	e := newEnv(t)
	id, _, codes := e.enrolled(t)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.authn.UseRecoveryCode(context.Background(), id, codes[0]) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent uses succeeded, want 1", wins.Load())
	}
}

// ---- Onboarding PIN step ----

func TestOnboardingPIN(t *testing.T) {
	e := newEnv(t)
	b, id := e.verifiedUser(t)
	set := func(p, confirm string) int {
		return b.send(http.MethodPost, "/api/onboarding/pin", map[string]string{"pin": p, "pin_confirm": confirm}).Code
	}
	if got := set("135790", "135790"); got != http.StatusConflict {
		t.Fatalf("PIN before the authenticator = %d, want 409", got)
	}
	_, key := b.startTOTP()
	if _, status := b.confirmTOTP(codeAt(t, key, time.Now())); status != http.StatusOK {
		t.Fatal("confirm failed")
	}

	// A mobile whose last 6 digits match no other rule, so only the mobile check can reject them.
	if _, err := e.pool.Exec(context.Background(), "UPDATE users SET mobile = '9811357924' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"mismatch":         {"135790", "135791"},
		"weak":             {"123456", "123456"},
		"last 6 of mobile": {"357924", "357924"},
		"not digits":       {"12345a", "12345a"},
	} {
		if got := set(c[0], c[1]); got != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d, want 422", name, got)
		}
	}
	if got := set("135790", "135790"); got != http.StatusNoContent {
		t.Fatalf("good PIN = %d, want 204", got)
	}
	if got := set("246813", "246813"); got != http.StatusConflict {
		t.Fatalf("second PIN = %d, want 409", got)
	}
	if err := e.pins.Verify(context.Background(), id, "135790"); err != nil {
		t.Fatalf("stored PIN does not verify: %v", err)
	}
}

func TestPINStepNeedsTheEarlierSteps(t *testing.T) {
	e := newEnv(t)
	anon := e.browser(t)
	if rec := anon.send(http.MethodPost, "/api/onboarding/pin", map[string]string{"pin": "135790", "pin_confirm": "135790"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d, want 401", rec.Code)
	}
	b := e.browser(t)
	b.register(form(newEmail())) // email not verified yet
	if rec := b.send(http.MethodPost, "/api/onboarding/pin", map[string]string{"pin": "135790", "pin_confirm": "135790"}); rec.Code != http.StatusConflict {
		t.Fatalf("unverified email = %d, want 409", rec.Code)
	}
}
