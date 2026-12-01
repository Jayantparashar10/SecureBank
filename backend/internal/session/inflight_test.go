package session

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// slowRequest starts a request with cookie that waits until release is
// closed, and returns once the handler is running (the session is loaded).
func (e *env) slowRequest(t *testing.T, cookie *http.Cookie) (release func() *httptest.ResponseRecorder) {
	t.Helper()
	entered, done := make(chan struct{}), make(chan *httptest.ResponseRecorder)
	stop := make(chan struct{})
	slow := chi.NewRouter()
	slow.Use(e.m.LoadAndSave)
	slow.Get("/slow", func(w http.ResponseWriter, r *http.Request) { close(entered); <-stop; w.WriteHeader(http.StatusOK) })
	go func() {
		req := httptest.NewRequest(http.MethodGet, "https://bank.test/slow", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		slow.ServeHTTP(rec, req)
		done <- rec
	}()
	<-entered
	return func() *httptest.ResponseRecorder { close(stop); return <-done }
}

// A request in flight when the session is revoked saves the session row
// again as it ends; the session must stay revoked anyway.
func TestInFlightRequestDoesNotBringBackARevokedSession(t *testing.T) {
	e := newEnv(t)
	user := e.newUser(t)
	laptop, phone := e.browser(t), e.browser(t)
	laptop.login(user, Full)

	finish := e.slowRequest(t, laptop.cookie)
	phone.login(user, Full) // one session per user: ends the laptop's
	finish()
	if rec := laptop.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked laptop session after its in-flight request = %d, want 401", rec.Code)
	}
	if rec := phone.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusOK {
		t.Errorf("the new session = %d, want 200", rec.Code)
	}
}

func TestInFlightRequestDoesNotUndoLogout(t *testing.T) {
	e := newEnv(t)
	user := e.newUser(t)
	tab := e.browser(t)
	tab.login(user, Full)
	old := tab.cookie

	finish := e.slowRequest(t, old)
	if rec := tab.do(http.MethodPost, "/api/auth/logout", true); rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d", rec.Code)
	}
	finish()
	tab.cookie = old // the late response re-sends the old token
	if rec := tab.do(http.MethodGet, "/test/account", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after logout and a late response: %d, want 401", rec.Code)
	}
}

func TestEachRequestUpdatesLastSeen(t *testing.T) {
	e := newEnv(t)
	user := e.newUser(t)
	b := e.browser(t)
	b.login(user, Full)
	if _, err := e.pool.Exec(context.Background(), "UPDATE user_sessions SET last_seen_at = now() - interval '3 minutes' WHERE user_id = $1", user); err != nil {
		t.Fatal(err)
	}
	b.do(http.MethodGet, "/test/account", false)
	var seen time.Time
	if err := e.pool.QueryRow(context.Background(), "SELECT last_seen_at FROM user_sessions WHERE user_id = $1", user).Scan(&seen); err != nil || time.Since(seen) > time.Minute {
		t.Errorf("last_seen_at = %v (%v), want just now", seen, err)
	}
}
