package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/auth"
	"securebank/internal/cron"
	"securebank/internal/kyc"
	"securebank/internal/mail"
	"securebank/internal/notify"
	emailotp "securebank/internal/otp"
	"securebank/internal/payees"
	"securebank/internal/pin"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/staff"
	"securebank/internal/store"
	"securebank/internal/testdb"
	"securebank/internal/transfers"
)

// The full router against the test database, with fakes only for the
// outside services (mail, Turnstile, HIBP).

type noMail struct{}

func (noMail) Send(context.Context, uuid.NullUUID, mail.Template, string, map[string]string) error {
	return nil
}

type passCaptcha struct{}

func (passCaptcha) Verify(context.Context, string, netip.Addr) error { return nil }

type neverBreached struct{}

func (neverBreached) Breached(context.Context, string) (bool, error) { return false, nil }

// mailbox records the staff console's emails.
type mailbox struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct {
	template mail.Template
	to       string
	data     map[string]string
}

func (m *mailbox) Send(_ context.Context, _ uuid.NullUUID, t mail.Template, to string, data map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{t, to, data})
	return nil
}

func (m *mailbox) to(addr string) []sentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []sentMail
	for _, s := range m.sent {
		if s.to == addr {
			out = append(out, s)
		}
	}
	return out
}

type testAPI struct {
	mail  *mailbox
	h     http.Handler
	pool  *pgxpool.Pool
	authn *auth.Authenticator
	pins  *pin.Service
}

func newTestAPI(t *testing.T) *testAPI {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sessions, limiter := session.New(pool), ratelimit.New(pool)
	cipher, _ := crypto.NewCipher(bytes.Repeat([]byte{1}, 32))
	a := &testAPI{pool: pool, authn: auth.NewAuthenticator(pool, cipher, bytes.Repeat([]byte{2}, 32)),
		pins: pin.New(pool, bytes.Repeat([]byte{4}, 32))}
	svc := auth.NewService(auth.Deps{Pool: pool, Sessions: sessions, OTP: emailotp.New(bytes.Repeat([]byte{3}, 32), pool, noMail{}),
		Mailer: notify.Sender{Next: noMail{}, Pool: pool}, Captcha: passCaptcha{}, Breach: neverBreached{}, Authn: a.authn, PINs: a.pins,
		DeviceKey: bytes.Repeat([]byte{5}, 32), AuditKey: testdb.AuditKey, Limiter: limiter})
	a.mail = &mailbox{}
	notified := notify.Sender{Next: a.mail, Pool: pool}                  // as in main: alert emails are also notifications
	mailedOTP := emailotp.New(bytes.Repeat([]byte{3}, 32), pool, a.mail) // payee and transfer codes land in the mailbox
	payeeSvc := payees.New(payees.Deps{Pool: pool, Sessions: sessions, OTP: mailedOTP, Limiter: limiter,
		TokenKey: bytes.Repeat([]byte{2}, 32), AuditKey: testdb.AuditKey})
	transferSvc := transfers.New(transfers.Deps{Pool: pool, Sessions: sessions, PINs: a.pins, OTP: mailedOTP, StepUp: svc,
		Payees: payeeSvc, Mailer: notified, AuditKey: testdb.AuditKey})
	a.h = NewRouter(false, Deps{Sessions: sessions, Limiter: limiter, Auth: auth.NewHandler(svc, sessions, limiter),
		KYC: kyc.NewHandler(kyc.New(pool, cipher, testdb.AuditKey), sessions),
		Staff: staff.NewHandler(staff.New(staff.Deps{Pool: pool, Sessions: sessions, Accounts: accounts.New(testdb.AuditKey),
			StepUp: svc, Mailer: notified, AuditKey: testdb.AuditKey}), sessions),
		Payees:    payees.NewHandler(payeeSvc, sessions),
		Transfers: transfers.NewHandler(transferSvc, sessions),
		Accounts:  accounts.NewHandler(accounts.NewViewer(pool, sessions), sessions),
		Notify:    notify.NewHandler(notify.New(pool, sessions), sessions),
		Audit:     audit.NewHandler(pool, sessions, testdb.AuditKey),
		// The shared test database: tests here only check refusals. Cleanup runs are in internal/cron, on a database of their own.
		Cron: cron.New(pool, testdb.AuditKey, transferSvc), CronSecret: harnessCronSecret})
	return a
}

const harnessCronSecret = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="

const harnessPassword = "a long unique router passphrase 3"

type user struct {
	id         uuid.UUID
	customerID string
	email      string
	totpKey    string
}

// newUser creates a user with a verified email, a confirmed authenticator,
// the given role and status, and (if withPIN) a PIN.
func (a *testAPI) newUser(t *testing.T, role, status string, withPIN bool) user {
	t.Helper()
	ctx := context.Background()
	hash, _ := crypto.HashPassword(harnessPassword)
	u := user{customerID: testdb.CustomerID(t, a.pool), email: "api." + crypto.RandomDigits(10) + "@example.test"}
	row, err := store.New(a.pool).CreateUser(ctx, store.CreateUserParams{CustomerID: u.customerID, Role: role, FullName: "Kiran Rao",
		Email: u.email, Mobile: "9876543210", PasswordHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	u.id = row.ID
	if _, err := a.pool.Exec(ctx, "UPDATE users SET status = $2, email_verified_at = now() WHERE id = $1", u.id, status); err != nil {
		t.Fatal(err)
	}
	enr, err := a.authn.Start(ctx, u.id, u.customerID)
	if err != nil {
		t.Fatal(err)
	}
	u.totpKey = enr.ManualKey
	// Confirm with the previous step's code, so the current step is free for sign-in.
	// Not in a step's last 2 s: crossing the boundary before Confirm checks the
	// code would make it two steps old (outside the ±1 skew). Seen under -race.
	if r := time.Now().Unix() % 30; r >= 28 {
		time.Sleep(time.Duration(30-r) * time.Second)
	}
	if _, err := a.authn.Confirm(ctx, u.id, totpAt(t, u.totpKey, time.Now().Add(-30*time.Second)), nil); err != nil {
		t.Fatal(err)
	}
	if withPIN {
		if err := a.pins.Set(ctx, u.id, "135790"); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

func totpAt(t *testing.T, key string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(key, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

type client struct {
	t      *testing.T
	a      *testAPI
	ip     string
	cookie *http.Cookie
	csrf   string
	header http.Header // extra request headers (Idempotency-Key)
}

func (a *testAPI) client(t *testing.T) *client {
	r := crypto.RandomBytes(3)
	c := &client{t: t, a: a, ip: fmt.Sprintf("10.%d.%d.%d", r[0], r[1], r[2])}
	c.fetchCSRF()
	return c
}

// do sends a request with the session cookie and CSRF token.
func (c *client) do(method, path, contentType string, body io.Reader) *httptest.ResponseRecorder {
	c.t.Helper()
	if body == nil {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, "https://bank.test"+path, body)
	req.RemoteAddr = c.ip + ":4000"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-CSRF-Token", c.csrf)
	for k, v := range c.header {
		req.Header[k] = v
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	rec := httptest.NewRecorder()
	c.a.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == session.CookieName {
			c.cookie = ck
		}
	}
	return rec
}

func (c *client) json(method, path, body string) *httptest.ResponseRecorder {
	return c.do(method, path, "application/json", strings.NewReader(body))
}

func (c *client) fetchCSRF() {
	c.t.Helper()
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(c.do(http.MethodGet, "/api/auth/csrf", "", nil).Body.Bytes(), &out)
	c.csrf = out.CSRFToken
}

// passwordStep signs in with the password only (pre-2FA, or onboarding for a user still onboarding).
func (c *client) passwordStep(u user) {
	c.t.Helper()
	if rec := c.json(http.MethodPost, "/api/auth/login", `{"customer_id":"`+u.customerID+`","password":"`+harnessPassword+`"}`); rec.Code != http.StatusOK {
		c.t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	c.fetchCSRF()
}

// signIn completes both steps with the current authenticator code.
func (c *client) signIn(u user) {
	c.t.Helper()
	c.passwordStep(u)
	if rec := c.json(http.MethodPost, "/api/auth/login/totp", `{"code":"`+totpAt(c.t, u.totpKey, time.Now())+`"}`); rec.Code != http.StatusOK {
		c.t.Fatalf("second factor = %d %s", rec.Code, rec.Body.String())
	}
	c.fetchCSRF()
}
