package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// Routes a pre-2FA session may use: public ones and the second-factor steps.
var openToPre2FA = map[string]bool{
	"GET /api/health":                   true,
	"GET /api/auth/csrf":                true,
	"POST /api/auth/logout":             true,
	"POST /api/auth/register":           true,
	"POST /api/auth/login":              true,
	"POST /api/auth/login/totp":         true,
	"POST /api/auth/login/verify-email": true,
	"POST /api/auth/password/forgot":    true,
	"POST /api/auth/password/reset":     true,
}

// A pre-2FA session gets 401 on every other route. The routes are
// read from the real router, so a route added later is covered automatically.
func TestPre2FASessionReachesOnlyTheSecondFactor(t *testing.T) {
	a := newTestAPI(t)
	c := a.client(t)
	c.passwordStep(a.newUser(t, "customer", "active", true))

	checked := 0
	err := chi.Walk(a.h.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if openToPre2FA[method+" "+route] {
			return nil
		}
		path := strings.NewReplacer("{", "", "}", "").Replace(route) // any value: the level check comes first
		if rec := c.json(method, path, "{}"); rec.Code != http.StatusUnauthorized {
			t.Errorf("pre-2FA %s %s = %d, want 401", method, route, rec.Code)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 53 { // the non-public routes when this test was written
		t.Fatalf("only %d routes checked; the walk missed routes", checked)
	}
	t.Logf("%d routes refuse a pre-2FA session", checked)
}
