package session

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

// env is one test's database plus a router with the real session pipeline
// (cross-origin, session load, CSRF) and two test-only routes: a login stand-in and a Full-only page.
type env struct {
	pool *pgxpool.Pool
	h    http.Handler
	m    *Manager
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	m := New(pool)
	r := chi.NewRouter()
	r.Use(httpx.RequestID, httpx.CrossOrigin, m.LoadAndSave, m.CSRF)
	r.Route("/api", m.Routes)
	r.Post("/test/login", func(w http.ResponseWriter, r *http.Request) {
		id := Identity{
			UserID: uuid.MustParse(r.URL.Query().Get("user")),
			Role:   "customer",
			Level:  Level(r.URL.Query().Get("level")),
		}
		if err := m.Login(r.Context(), id, netip.MustParseAddr("192.0.2.10"), "test-agent"); err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	r.Post("/test/change", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	r.With(m.RequireLevel(Full)).Get("/test/account", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(m.UserID(r.Context())))
	})
	r.With(m.RequireLevel(Full), m.RequireRole("support", "manager")).Get("/test/staff", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	r.With(m.RequireLevel(Pre2FA)).Get("/test/second-factor", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	return &env{pool: pool, h: r, m: m}
}

func (e *env) newUser(t *testing.T) uuid.UUID {
	t.Helper()
	digits := strings.TrimPrefix(testdb.CustomerID(t, e.pool), "SB")
	u, err := store.New(e.pool).CreateUser(context.Background(), store.CreateUserParams{
		CustomerID:   "SB" + digits,
		Role:         "customer",
		FullName:     "Session Tester",
		Email:        "session." + digits + "@example.test",
		Mobile:       "9" + crypto.RandomDigits(9),
		PasswordHash: "not-a-real-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func (e *env) userSessions(t *testing.T, userID uuid.UUID) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM user_sessions WHERE user_id = $1", userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// browser keeps one session cookie and CSRF token, like a real browser tab.
type browser struct {
	t      *testing.T
	e      *env
	cookie *http.Cookie
	csrf   string
}

func (e *env) browser(t *testing.T) *browser { return &browser{t: t, e: e} }

func (b *browser) do(method, path string, sendCSRF bool) *httptest.ResponseRecorder {
	b.t.Helper()
	req := httptest.NewRequest(method, "https://bank.test"+path, nil)
	if b.cookie != nil {
		req.AddCookie(b.cookie)
	}
	if sendCSRF {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	rec := httptest.NewRecorder()
	b.e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			if c.MaxAge < 0 {
				b.cookie = nil
			} else {
				b.cookie = c
			}
		}
	}
	return rec
}

func (b *browser) fetchCSRF() {
	b.t.Helper()
	rec := b.do(http.MethodGet, "/api/auth/csrf", false)
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.CSRFToken == "" {
		b.t.Fatalf("GET /api/auth/csrf = %d %s", rec.Code, rec.Body.String())
	}
	b.csrf = body.CSRFToken
}

// login signs in through the test route, then refreshes the CSRF token as the frontend does.
func (b *browser) login(user uuid.UUID, level Level) {
	b.t.Helper()
	if b.csrf == "" {
		b.fetchCSRF()
	}
	if rec := b.do(http.MethodPost, "/test/login?user="+user.String()+"&level="+string(level), true); rec.Code != http.StatusNoContent {
		b.t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	b.fetchCSRF()
}

func (b *browser) clone() *browser {
	c := *b
	return &c
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error.Code
}

func TestCSRFEndpointStartsASecureSession(t *testing.T) {
	b := newEnv(t).browser(t)
	b.fetchCSRF()

	c := b.cookie
	if c == nil {
		t.Fatal("no session cookie set")
	}
	if c.Name != "__Host-sb_session" || c.Path != "/" || c.Domain != "" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie flags wrong: %+v", c)
	}
	if !c.Expires.IsZero() || c.MaxAge != 0 {
		t.Fatalf("cookie should end with the browser session, got Expires=%v MaxAge=%d", c.Expires, c.MaxAge)
	}

	first := b.csrf
	b.fetchCSRF()
	if b.csrf != first {
		t.Fatal("CSRF token changed within the same session")
	}
}

func TestStateChangesNeedTheCSRFToken(t *testing.T) {
	e := newEnv(t)

	noSession := e.browser(t)
	if rec := noSession.do(http.MethodPost, "/test/change", false); rec.Code != http.StatusForbidden || errorCode(t, rec) != "csrf_failed" {
		t.Fatalf("POST without a session = %d %s", rec.Code, rec.Body.String())
	}

	b := e.browser(t)
	b.fetchCSRF()
	if rec := b.do(http.MethodPost, "/test/change", false); rec.Code != http.StatusForbidden || errorCode(t, rec) != "csrf_failed" {
		t.Fatalf("POST without the header = %d %s", rec.Code, rec.Body.String())
	}
	good := b.csrf
	b.csrf = good[:len(good)-1] + "x"
	if rec := b.do(http.MethodPost, "/test/change", true); rec.Code != http.StatusForbidden {
		t.Fatalf("POST with a wrong token = %d", rec.Code)
	}
	b.csrf = good
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := b.do(method, "/test/change", false)
		if method != http.MethodPost && rec.Code == http.StatusNoContent {
			t.Fatalf("%s passed without a CSRF token", method)
		}
	}
	if rec := b.do(http.MethodPost, "/test/change", true); rec.Code != http.StatusNoContent {
		t.Fatalf("POST with the right token = %d %s", rec.Code, rec.Body.String())
	}

	// Another session's token is no good either.
	other := e.browser(t)
	other.fetchCSRF()
	other.csrf = b.csrf
	if rec := other.do(http.MethodPost, "/test/change", true); rec.Code != http.StatusForbidden {
		t.Fatalf("POST with another session's token = %d", rec.Code)
	}
}

func TestLoginIssuesANewSessionIDAndCSRFToken(t *testing.T) {
	e := newEnv(t)
	user := e.newUser(t)

	b := e.browser(t)
	b.fetchCSRF()
	before := b.clone()

	b.login(user, Full)

	if b.cookie.Value == before.cookie.Value {
		t.Fatal("session ID was not renewed at login (session fixation)")
	}
	if b.csrf == before.csrf {
		t.Fatal("CSRF token was not rotated at login")
	}
	if rec := b.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusOK || rec.Body.String() != user.String() {
		t.Fatalf("new session = %d %q", rec.Code, rec.Body.String())
	}
	// A fixed pre-login cookie no longer works, and the old token is useless.
	if rec := before.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("pre-login cookie after login = %d, want 401", rec.Code)
	}
	b.csrf = before.csrf
	if rec := b.do(http.MethodPost, "/test/change", true); rec.Code != http.StatusForbidden {
		t.Fatalf("pre-login CSRF token after login = %d, want 403", rec.Code)
	}
}

func TestOldCookieRejectedAfterLogout(t *testing.T) {
	e := newEnv(t)
	user := e.newUser(t)
	b := e.browser(t)
	b.login(user, Full)
	stolen := b.clone()

	if rec := b.do(http.MethodPost, "/api/auth/logout", true); rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d %s", rec.Code, rec.Body.String())
	}
	if b.cookie != nil {
		t.Fatal("logout did not clear the cookie")
	}
	if rec := stolen.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old cookie after logout = %d, want 401", rec.Code)
	}
	if n := e.userSessions(t, user); n != 0 {
		t.Fatalf("user_sessions rows after logout = %d, want 0", n)
	}
}

func TestSecondLoginElsewhereEndsTheFirst(t *testing.T) {
	e := newEnv(t)
	user := e.newUser(t)

	laptop, phone := e.browser(t), e.browser(t)
	laptop.login(user, Full)
	phone.login(user, Full)

	if rec := laptop.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("first session after a second login = %d, want 401", rec.Code)
	}
	if rec := phone.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusOK {
		t.Fatalf("second session = %d, want 200", rec.Code)
	}
	if n := e.userSessions(t, user); n != 1 {
		t.Fatalf("user_sessions rows = %d, want 1", n)
	}

	// Another user's session is untouched.
	other := e.browser(t)
	other.login(e.newUser(t), Full)
	if rec := phone.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusOK {
		t.Fatalf("another user's login ended this session: %d", rec.Code)
	}
}

func TestExpiredSessionIsRejected(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	b.login(e.newUser(t), Full)

	// Simulate 5 idle minutes passing: the stored expiry is in the past.
	if _, err := e.pool.Exec(context.Background(), "UPDATE sessions SET expiry = now() - interval '1 second' WHERE token = $1", b.cookie.Value); err != nil {
		t.Fatal(err)
	}
	if rec := b.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired session = %d, want 401", rec.Code)
	}
}

func TestOnlyFullSessionsReachFullRoutes(t *testing.T) {
	e := newEnv(t)
	for _, level := range []Level{Onboarding, Pre2FA} {
		b := e.browser(t)
		b.login(e.newUser(t), level)
		if rec := b.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "unauthenticated" {
			t.Errorf("%s session on a Full route = %d %s, want 401", level, rec.Code, rec.Body.String())
		}
	}
	anon := e.browser(t)
	anon.fetchCSRF()
	if rec := anon.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous session on a Full route = %d, want 401", rec.Code)
	}
}

func TestKeepalive(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		level Level
		want  int
	}{
		{Onboarding, http.StatusOK}, // onboarding sessions may keep alive
		{Full, http.StatusOK},
		{Pre2FA, http.StatusUnauthorized}, // fixed 5-minute window
		{Anonymous, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(string(tc.level), func(t *testing.T) {
			b := e.browser(t)
			if tc.level == Anonymous {
				b.fetchCSRF()
			} else {
				b.login(e.newUser(t), tc.level)
			}
			rec := b.do(http.MethodPost, "/api/auth/session/keepalive", true)
			if rec.Code != tc.want {
				t.Fatalf("keepalive = %d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if tc.want != http.StatusOK {
				return
			}
			var body struct {
				IdleExpiresAt     time.Time `json:"idle_expires_at"`
				AbsoluteExpiresAt time.Time `json:"absolute_expires_at"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if d := time.Until(body.IdleExpiresAt); d < 4*time.Minute+50*time.Second || d > 5*time.Minute+time.Second {
				t.Fatalf("idle_expires_at is %v from now, want about 5 minutes", d)
			}
			if d := time.Until(body.AbsoluteExpiresAt); d < 29*time.Minute || d > 30*time.Minute+time.Second {
				t.Fatalf("absolute_expires_at is %v from now, want about 30 minutes", d)
			}
		})
	}
}

// Requests do not extend the pre-2FA window.
func TestPre2FAWindowIsFiveMinutes(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	b.login(e.newUser(t), Pre2FA)
	start := time.Now()
	if rec := b.do(http.MethodGet, "/test/second-factor", false); rec.Code != http.StatusNoContent {
		t.Fatalf("fresh pre-2FA = %d, want 204", rec.Code)
	}
	e.m.now = func() time.Time { return start.Add(4*time.Minute + 50*time.Second) }
	if rec := b.do(http.MethodGet, "/test/second-factor", false); rec.Code != http.StatusNoContent {
		t.Fatalf("pre-2FA at 4m50s = %d, want 204", rec.Code)
	}
	e.m.now = func() time.Time { return start.Add(Pre2FAWindow + time.Second) }
	if rec := b.do(http.MethodGet, "/test/second-factor", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("pre-2FA after 5 minutes = %d, want 401", rec.Code)
	}
}

func TestRequireRole(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	b.login(e.newUser(t), Full) // the test login route signs in as a customer
	if rec := b.do(http.MethodGet, "/test/staff", false); rec.Code != http.StatusForbidden || errorCode(t, rec) != "forbidden" {
		t.Fatalf("customer on a staff route = %d %s, want 403", rec.Code, rec.Body.String())
	}
}

// Every response of an onboarding or full session tells
// the client's timer when the session expires; anonymous, pre-2FA and
// revoked sessions get no expiry headers.
func TestExpiryHeaders(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		level Level
		want  bool
	}{
		{Onboarding, true},
		{Full, true},
		{Pre2FA, false},
		{Anonymous, false},
	}
	for _, tc := range cases {
		t.Run(string(tc.level), func(t *testing.T) {
			b := e.browser(t)
			if tc.level == Anonymous {
				b.fetchCSRF()
			} else {
				b.login(e.newUser(t), tc.level)
			}
			// Any request carries them, a refused one included (the session was still extended).
			for _, rec := range []*httptest.ResponseRecorder{
				b.do(http.MethodGet, "/api/auth/csrf", false),
				b.do(http.MethodGet, "/test/staff", false),
			} {
				idle, abs := rec.Header().Get(HeaderIdleExpires), rec.Header().Get(HeaderAbsoluteExpires)
				if !tc.want {
					if idle != "" || abs != "" {
						t.Fatalf("expiry headers on a %s session: %q %q", tc.level, idle, abs)
					}
					continue
				}
				idleAt, err1 := time.Parse(time.RFC3339, idle)
				absAt, err2 := time.Parse(time.RFC3339, abs)
				if err1 != nil || err2 != nil {
					t.Fatalf("expiry headers %q %q are not RFC 3339", idle, abs)
				}
				if d := time.Until(idleAt); d < 4*time.Minute+50*time.Second || d > 5*time.Minute+time.Second {
					t.Fatalf("idle expiry is %v from now, want about 5 minutes", d)
				}
				if d := time.Until(absAt); d < 29*time.Minute || d > 30*time.Minute+time.Second {
					t.Fatalf("absolute expiry is %v from now, want about 30 minutes", d)
				}
			}
		})
	}

	t.Run("revoked full session", func(t *testing.T) {
		b := e.browser(t)
		user := e.newUser(t)
		b.login(user, Full)
		if _, err := e.pool.Exec(context.Background(), "DELETE FROM user_sessions WHERE user_id = $1", user); err != nil {
			t.Fatal(err)
		}
		rec := b.do(http.MethodGet, "/api/auth/csrf", false)
		if h := rec.Header().Get(HeaderIdleExpires); h != "" {
			t.Fatalf("a revoked session still reported an expiry: %q", h)
		}
	})
}

// The idle expiry never passes the absolute deadline.
func TestIdleExpiryHeaderCappedByDeadline(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	b.login(e.newUser(t), Full)
	e.m.now = func() time.Time { return time.Now().Add(28 * time.Minute) } // 2 minutes before the deadline
	t.Cleanup(func() { e.m.now = time.Now })

	rec := b.do(http.MethodGet, "/api/auth/csrf", false)
	if idle, abs := rec.Header().Get(HeaderIdleExpires), rec.Header().Get(HeaderAbsoluteExpires); idle == "" || idle != abs {
		t.Fatalf("idle %q, absolute %q: want the idle expiry capped at the deadline", idle, abs)
	}
}
