package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/auth"
	"securebank/internal/kyc"
	"securebank/internal/notify"
	"securebank/internal/payees"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/staff"
	"securebank/internal/transfers"
)

// router builds the real router. The pool connects lazily and points nowhere,
// so these tests only exercise routes that never touch the session store
// (internal/session has the database-backed tests).
func router() http.Handler {
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none")
	if err != nil {
		panic(err)
	}
	sessions, limiter := session.New(pool), ratelimit.New(pool)
	return NewRouter(false, Deps{Sessions: sessions, Limiter: limiter, Auth: auth.NewHandler(nil, sessions, limiter), KYC: kyc.NewHandler(nil, sessions), Staff: staff.NewHandler(nil, sessions), Payees: payees.NewHandler(nil, sessions), Transfers: transfers.NewHandler(nil, sessions),
		Accounts: accounts.NewHandler(nil, sessions), Notify: notify.NewHandler(nil, sessions)})
}

func serve(method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestHealth(t *testing.T) {
	rec := serve(http.MethodGet, "/api/health")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Body.String(); got != `{"status":"ok"}` {
		t.Errorf("body = %s, want {\"status\":\"ok\"}", got)
	}
}

func TestErrorsUseTheEnvelope(t *testing.T) {
	cases := []struct {
		method, path string
		status       int
		code         string
	}{
		{http.MethodGet, "/health", http.StatusNotFound, "not_found"},
		{http.MethodGet, "/api/nope", http.StatusNotFound, "not_found"},
		{http.MethodPost, "/api/health", http.StatusMethodNotAllowed, "method_not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := serve(tc.method, tc.path)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			var body struct {
				Error     struct{ Code string } `json:"error"`
				RequestID string                `json:"request_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("not the error envelope: %s", rec.Body.String())
			}
			if body.Error.Code != tc.code || body.RequestID != rec.Header().Get("X-Request-ID") || body.RequestID == "" {
				t.Fatalf("unexpected envelope %s (X-Request-ID %q)", rec.Body.String(), rec.Header().Get("X-Request-ID"))
			}
		})
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	want := map[string]string{
		"Strict-Transport-Security":    "max-age=63072000; includeSubDomains",
		"X-Content-Type-Options":       "nosniff",
		"Cache-Control":                "no-store",
		"Referrer-Policy":              "no-referrer",
		"X-Frame-Options":              "DENY",
		"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for _, path := range []string{"/api/health", "/api/missing", "/elsewhere"} {
		rec := serve(http.MethodGet, path)
		for k, v := range want {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("GET %s: %s = %q, want %q", path, k, got, v)
			}
		}
		if rec.Header().Get("X-Request-ID") == "" {
			t.Errorf("GET %s: missing X-Request-ID", path)
		}
	}
}
