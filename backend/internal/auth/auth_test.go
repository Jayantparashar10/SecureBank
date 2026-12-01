package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/captcha"
	"securebank/internal/mail"
	"securebank/internal/otp"
	"securebank/internal/pin"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/testdb"
)

// ---- Fakes for the outside services ----

type fakeMailer struct {
	mu     sync.Mutex
	sent   []sentMail
	failTo string // sending to this address fails (SMTP down)
}

type sentMail struct {
	template mail.Template
	to       string
	data     map[string]string
}

func (f *fakeMailer) Send(_ context.Context, _ uuid.NullUUID, t mail.Template, to string, data map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failTo != "" && strings.EqualFold(to, f.failTo) {
		return errors.New("fake SMTP: unavailable")
	}
	f.sent = append(f.sent, sentMail{t, to, data})
	return nil
}

// to returns the emails sent to addr.
func (f *fakeMailer) to(addr string) []sentMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sentMail
	for _, m := range f.sent {
		if strings.EqualFold(m.to, addr) {
			out = append(out, m)
		}
	}
	return out
}

type fakeCaptcha struct {
	mu     sync.Mutex
	calls  int
	reject bool
}

func (f *fakeCaptcha) Verify(context.Context, string, netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.reject {
		return captcha.ErrRejected
	}
	return nil
}

type fakeBreach struct {
	breached map[string]bool
	down     bool
}

func (f *fakeBreach) Breached(_ context.Context, pw string) (bool, error) {
	if f.down {
		return false, errors.New("pwned passwords: timeout")
	}
	return f.breached[pw], nil
}

// ---- Test environment: the real pipeline against Postgres ----

type env struct {
	pool    *pgxpool.Pool
	h       http.Handler
	mailer  *fakeMailer
	captcha *fakeCaptcha
	breach  *fakeBreach
	authn   *Authenticator
	pins    *pin.Service
	clock   time.Time // see useClock
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	e := &env{pool: pool, mailer: &fakeMailer{}, captcha: &fakeCaptcha{},
		breach: &fakeBreach{breached: map[string]bool{"Password123!": true}}}
	sessions := session.New(pool)
	limiter := ratelimit.New(pool)
	otps := otp.New(bytes.Repeat([]byte{7}, 32), pool, e.mailer)
	cipher, err := crypto.NewCipher(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.authn = NewAuthenticator(pool, cipher, bytes.Repeat([]byte{8}, 32))
	e.pins = pin.New(pool, bytes.Repeat([]byte{6}, 32))
	h := NewHandler(NewService(Deps{Pool: pool, Sessions: sessions, OTP: otps, Mailer: e.mailer, Captcha: e.captcha,
		Breach: e.breach, Authn: e.authn, PINs: e.pins, DeviceKey: bytes.Repeat([]byte{4}, 32),
		AuditKey: testdb.AuditKey, Limiter: limiter}), sessions, limiter)

	r := chi.NewRouter()
	r.Use(httpx.RealIP(false), httpx.RequestID, httpx.CrossOrigin, sessions.LoadAndSave, sessions.CSRF)
	r.Route("/api", func(r chi.Router) {
		sessions.Routes(r)
		h.Routes(r)
	})
	e.h = r
	return e
}

type browser struct {
	t       *testing.T
	e       *env
	ip      string
	cookie  *http.Cookie            // the session cookie
	cookies map[string]*http.Cookie // every cookie the browser holds, by name
	csrf    string
}

// browser returns a client with its own IP, so per-IP limits never collide across tests.
func (e *env) browser(t *testing.T) *browser {
	r := crypto.RandomBytes(3) // octets as plain numbers: "10.07.x.x" would not parse as an IP
	b := &browser{t: t, e: e, ip: fmt.Sprintf("10.%d.%d.%d", r[0], r[1], r[2])}
	b.refreshCSRF()
	return b
}

func (b *browser) send(method, path string, body any) *httptest.ResponseRecorder {
	b.t.Helper()
	var rd *bytes.Reader
	if s, ok := body.(string); ok {
		rd = bytes.NewReader([]byte(s))
	} else {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "https://bank.test"+path, rd)
	req.RemoteAddr = b.ip + ":50000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", b.csrf)
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.e.h.ServeHTTP(rec, req)
	if b.cookies == nil {
		b.cookies = map[string]*http.Cookie{}
	}
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
		if c.Name == session.CookieName {
			b.cookie = c
		}
	}
	return rec
}

func (b *browser) refreshCSRF() {
	b.t.Helper()
	rec := b.send(http.MethodGet, "/api/auth/csrf", nil)
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		b.t.Fatalf("csrf: %d %s", rec.Code, rec.Body.String())
	}
	b.csrf = out.CSRFToken
}

func newEmail() string { return "user." + crypto.RandomDigits(10) + "@example.test" }

func form(email string) map[string]string {
	return map[string]string{
		"full_name": "Ravi Sharma", "email": email, "mobile": "9876543210",
		"password": "a long unique passphrase 42", "captcha_token": "token-from-widget",
	}
}

// register signs up and refreshes the CSRF token, as the frontend does after a level change.
func (b *browser) register(f map[string]string) (uuid.UUID, *httptest.ResponseRecorder) {
	b.t.Helper()
	rec := b.send(http.MethodPost, "/api/auth/register", f)
	var out struct {
		ChallengeID uuid.UUID `json:"challenge_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code == http.StatusAccepted {
		b.refreshCSRF()
	}
	return out.ChallengeID, rec
}

func fieldErrors(t *testing.T, rec *httptest.ResponseRecorder) (string, map[string]string) {
	t.Helper()
	var out struct {
		Error struct {
			Code   string            `json:"code"`
			Fields map[string]string `json:"fields"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Error.Code, out.Error.Fields
}

func (e *env) codeFor(t *testing.T, addr string) string {
	t.Helper()
	mails := e.mailer.to(addr)
	for i := len(mails) - 1; i >= 0; i-- {
		if mails[i].template == mail.VerifyEmail {
			return mails[i].data["Code"]
		}
	}
	t.Fatalf("no verification email to %s: %+v", addr, mails)
	return ""
}

// ---- Registration ----

func TestRegisterCreatesAnOnboardingCustomerAndEmailsTheCode(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	email := newEmail()
	before := b.cookie.Value

	id, rec := b.register(form(email))
	if rec.Code != http.StatusAccepted || id == uuid.Nil {
		t.Fatalf("register = %d %s", rec.Code, rec.Body.String())
	}
	if b.cookie.Value == before {
		t.Fatal("session ID was not renewed at sign-up")
	}

	var customerID, status, hash string
	err := e.pool.QueryRow(context.Background(),
		"SELECT customer_id, status, password_hash FROM users WHERE email = $1", email).Scan(&customerID, &status, &hash)
	if err != nil {
		t.Fatal(err)
	}
	if status != "onboarding" || !strings.HasPrefix(customerID, "SB") || len(customerID) != 10 {
		t.Fatalf("user: customer_id %q status %q", customerID, status)
	}
	if !strings.HasPrefix(hash, "$argon2id$") || strings.Contains(hash, "passphrase") {
		t.Fatal("password not stored as an Argon2id hash")
	}
	m := e.mailer.to(email)
	if len(m) != 1 || m[0].template != mail.VerifyEmail || m[0].data["CustomerID"] != customerID || len(m[0].data["Code"]) != 6 {
		t.Fatalf("verification email: %+v", m)
	}
}

func TestDuplicateEmailGetsTheSameResponse(t *testing.T) {
	e := newEnv(t)
	email := newEmail()
	if _, rec := e.browser(t).register(form(email)); rec.Code != http.StatusAccepted {
		t.Fatalf("first sign-up = %d", rec.Code)
	}

	attacker := e.browser(t)
	before := attacker.cookie.Value
	f := form(strings.ToUpper(email[:1]) + email[1:]) // same address, different case (citext)
	f["full_name"] = "Someone Else"
	id, rec := attacker.register(f)

	if rec.Code != http.StatusAccepted || id == uuid.Nil {
		t.Fatalf("duplicate sign-up = %d %s, want the same 202", rec.Code, rec.Body.String())
	}
	if attacker.cookie.Value == before {
		t.Fatal("duplicate path did not renew the session like the real one")
	}
	var users int
	_ = e.pool.QueryRow(context.Background(), "SELECT count(*) FROM users WHERE email = $1", email).Scan(&users)
	if users != 1 {
		t.Fatalf("%d accounts with the email, want 1", users)
	}
	m := e.mailer.to(email)
	if len(m) != 2 || m[1].template != mail.RegistrationAttempt || m[1].data["Name"] != "Ravi Sharma" {
		t.Fatalf("owner should get a sign-up notice (with their own name): %+v", m)
	}

	// The next steps look the same as for a real new account.
	for i, want := range []int{http.StatusUnprocessableEntity, http.StatusUnprocessableEntity, http.StatusLocked} {
		rec := attacker.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": id.String(), "otp": "123456"})
		if rec.Code != want {
			t.Fatalf("phantom verify %d = %d, want %d", i+1, rec.Code, want)
		}
	}
	if rec := attacker.send(http.MethodPost, "/api/onboarding/email/resend", nil); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("phantom immediate resend = %d, want 429 like a real account", rec.Code)
	}
	if rec := attacker.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusConflict {
		t.Fatalf("phantom past email step = %d, want 409", rec.Code)
	}
}

// A made-up challenge ID gets the same answers on a real new account and on
// a phantom one: always 422, never counted towards the lock.
func TestMadeUpChallengeIDsDontRevealAnAccount(t *testing.T) {
	e := newEnv(t)
	email := newEmail()
	real := e.browser(t)
	if _, rec := real.register(form(email)); rec.Code != http.StatusAccepted {
		t.Fatalf("first sign-up = %d", rec.Code)
	}
	phantom := e.browser(t)
	if _, rec := phantom.register(form(email)); rec.Code != http.StatusAccepted {
		t.Fatalf("duplicate sign-up = %d", rec.Code)
	}
	for name, b := range map[string]*browser{"real": real, "phantom": phantom} {
		var got []int
		for range 4 {
			got = append(got, b.send(http.MethodPost, "/api/onboarding/email/verify",
				map[string]string{"challenge_id": uuid.NewString(), "otp": "123456"}).Code)
		}
		if fmt.Sprint(got) != "[422 422 422 422]" {
			t.Errorf("%s account, made-up challenge IDs: %v, want four 422s", name, got)
		}
	}
}

func TestRegisterValidatesFields(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)

	f := form("not-an-email")
	f["full_name"] = "<script>alert(1)</script>"
	f["mobile"] = "12345"
	f["captcha_token"] = ""
	_, rec := b.register(f)
	code, fields := fieldErrors(t, rec)
	if rec.Code != http.StatusUnprocessableEntity || code != "validation_failed" {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	for _, k := range []string{"full_name", "email", "mobile", "captcha_token"} {
		if fields[k] == "" {
			t.Errorf("no error for %s: %v", k, fields)
		}
	}
	if e.captcha.calls != 0 {
		t.Fatal("CAPTCHA was spent on a form that failed validation")
	}

	extra := form(newEmail())
	extra["role"] = "manager" // mass assignment
	if rec := b.send(http.MethodPost, "/api/auth/register", extra); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d, want 400", rec.Code)
	}
}

func TestCaptchaMustPass(t *testing.T) {
	e := newEnv(t)
	e.captcha.reject = true
	email := newEmail()
	_, rec := e.browser(t).register(form(email))
	if _, fields := fieldErrors(t, rec); rec.Code != http.StatusUnprocessableEntity || fields["captcha_token"] == "" {
		t.Fatalf("rejected CAPTCHA = %d %s", rec.Code, rec.Body.String())
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), "SELECT count(*) FROM users WHERE email = $1", email).Scan(&n)
	if n != 0 {
		t.Fatal("account created without a CAPTCHA pass")
	}
}

func TestPasswordPolicy(t *testing.T) {
	e := newEnv(t)
	email := newEmail()
	cases := map[string]string{
		"too short":          "short9!",
		"too long":           strings.Repeat("a", 129),
		"contains the email": "my-" + strings.ToUpper(email) + "-pw",
		"breached":           "Password123!", // in HIBP
	}
	for name, pw := range cases {
		t.Run(name, func(t *testing.T) {
			f := form(email)
			f["password"] = pw
			_, rec := e.browser(t).register(f)
			if _, fields := fieldErrors(t, rec); rec.Code != http.StatusUnprocessableEntity || fields["password"] == "" {
				t.Fatalf("got %d %s, want 422 on password", rec.Code, rec.Body.String())
			}
		})
	}
	f := form(email)
	f["password"] = strings.Repeat("é", 128) // 128 characters (256 bytes) is allowed
	if _, rec := e.browser(t).register(f); rec.Code != http.StatusAccepted {
		t.Fatalf("128-character password = %d %s", rec.Code, rec.Body.String())
	}
}

func TestBreachServiceDownStillAllowsSignUp(t *testing.T) {
	e := newEnv(t)
	e.breach.down = true
	if _, rec := e.browser(t).register(form(newEmail())); rec.Code != http.StatusAccepted {
		t.Fatalf("sign-up with HIBP unreachable = %d, want 202 (plan: accept and log)", rec.Code)
	}
}

func TestRegisterIsLimitedToFivePerHourPerIP(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	for i := 1; i <= 5; i++ {
		if _, rec := b.register(form(newEmail())); rec.Code != http.StatusAccepted {
			t.Fatalf("sign-up %d = %d", i, rec.Code)
		}
	}
	_, rec := b.register(form(newEmail()))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("6th sign-up = %d, want 429 with Retry-After", rec.Code)
	}
}

// ---- Email verification ----

func TestVerifyEmail(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	email := newEmail()
	id, _ := b.register(form(email))
	code := e.codeFor(t, email)

	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	rec := b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": id.String(), "otp": wrong})
	if _, fields := fieldErrors(t, rec); rec.Code != http.StatusUnprocessableEntity || fields["otp"] == "" {
		t.Fatalf("wrong code = %d %s", rec.Code, rec.Body.String())
	}

	rec = b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": id.String(), "otp": code})
	var out struct {
		CustomerID string `json:"customer_id"`
		Next       string `json:"next"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Next != "totp_setup" || !strings.HasPrefix(out.CustomerID, "SB") {
		t.Fatalf("right code = %d %s", rec.Code, rec.Body.String())
	}
	var verified bool
	_ = e.pool.QueryRow(context.Background(), "SELECT email_verified_at IS NOT NULL FROM users WHERE email = $1", email).Scan(&verified)
	if !verified {
		t.Fatal("email_verified_at not set")
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": id.String(), "otp": code}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reused code = %d, want 422", rec.Code)
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/email/resend", nil); rec.Code != http.StatusConflict {
		t.Fatalf("resend after verifying = %d, want 409", rec.Code)
	}
}

func TestThirdWrongCodeLocksTheChallenge(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	email := newEmail()
	id, _ := b.register(form(email))
	code := e.codeFor(t, email)
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	for i, want := range []int{422, 422, 423, 423} {
		otpValue := wrong
		if i == 3 {
			otpValue = code // the right code no longer helps
		}
		rec := b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": id.String(), "otp": otpValue})
		if rec.Code != want {
			t.Fatalf("attempt %d = %d, want %d", i+1, rec.Code, want)
		}
	}
}

func TestResendVerification(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	email := newEmail()
	first, _ := b.register(form(email))
	firstCode := e.codeFor(t, email)

	if rec := b.send(http.MethodPost, "/api/onboarding/email/resend", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("immediate resend = %d, want 429", rec.Code)
	}
	if _, err := e.pool.Exec(context.Background(), `UPDATE otp_challenges SET created_at = created_at - interval '61 seconds'
		WHERE user_id = (SELECT id FROM users WHERE email = $1)`, email); err != nil {
		t.Fatal(err)
	}
	rec := b.send(http.MethodPost, "/api/onboarding/email/resend", nil)
	var out struct {
		ChallengeID uuid.UUID `json:"challenge_id"`
	}
	if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.ChallengeID == first {
		t.Fatalf("resend after 61 s = %d %s", rec.Code, rec.Body.String())
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": first.String(), "otp": firstCode}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("old code after resend = %d, want 422", rec.Code)
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": out.ChallengeID.String(), "otp": e.codeFor(t, email)}); rec.Code != http.StatusOK {
		t.Fatalf("new code = %d %s", rec.Code, rec.Body.String())
	}
}

func TestEmailStepsNeedAnOnboardingSession(t *testing.T) {
	b := newEnv(t).browser(t) // anonymous
	for _, path := range []string{"/api/onboarding/email/verify", "/api/onboarding/email/resend"} {
		if rec := b.send(http.MethodPost, path, map[string]string{"challenge_id": uuid.NewString(), "otp": "123456"}); rec.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s = %d, want 401", path, rec.Code)
		}
	}
}

func TestUnverifiedUserCannotReachTheAuthenticatorStep(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	email := newEmail()
	id, _ := b.register(form(email))

	if rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusConflict {
		t.Fatalf("unverified = %d, want 409", rec.Code)
	}
	b.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": id.String(), "otp": e.codeFor(t, email)})
	if rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusOK {
		t.Fatalf("verified = %d, want 200", rec.Code)
	}
}
