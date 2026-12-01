package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"securebank/internal/platform/logging"
)

// captureLogs sends the default logger to a buffer for the test's duration.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(logging.New(&buf, slog.LevelDebug))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func decodeEnvelope(t *testing.T, body []byte) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("response is not the error envelope: %s", body)
	}
	return e
}

type transferBody struct {
	Amount string `json:"amount"`
	Remark string `json:"remark"`
}

func decodeRequest(body, contentType string, limit int64) error {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, limit)
	var dst transferBody
	return DecodeJSON(r, &dst)
}

func TestDecodeJSON(t *testing.T) {
	const ct = "application/json"
	cases := []struct {
		name, body, contentType string
		want                    error
	}{
		{"valid", `{"amount":"10.00","remark":"rent"}`, ct, nil},
		{"charset utf-8", `{"amount":"10.00"}`, "application/json; charset=utf-8", nil},
		{"trailing whitespace", "{\"amount\":\"1\"}\n  ", ct, nil},
		{"unknown field (mass assignment)", `{"amount":"10.00","role":"manager"}`, ct, ErrBadRequest},
		{"extra balance field", `{"amount":"10.00","balance":1000000}`, ct, ErrBadRequest},
		{"two objects", `{"amount":"1"}{"amount":"2"}`, ct, ErrBadRequest},
		{"trailing garbage", `{"amount":"1"} x`, ct, ErrBadRequest},
		{"array", `[{"amount":"1"}]`, ct, ErrBadRequest},
		{"wrong type", `{"amount":10}`, ct, ErrBadRequest},
		{"malformed", `{"amount":`, ct, ErrBadRequest},
		{"empty body", ``, ct, ErrBadRequest},
		{"no content type", `{"amount":"1"}`, "", ErrBadRequest},
		{"form content type", `amount=1`, "application/x-www-form-urlencoded", ErrBadRequest},
		{"text/plain", `{"amount":"1"}`, "text/plain", ErrBadRequest},
		{"other charset", `{"amount":"1"}`, "application/json; charset=latin1", ErrBadRequest},
		{"over the limit", `{"remark":"` + strings.Repeat("a", 200) + `"}`, ct, ErrTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := decodeRequest(tc.body, tc.contentType, 128); !errors.Is(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWriteErrorEnvelope(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(logging.WithRequestID(r.Context(), "req-1"))
	rec := httptest.NewRecorder()

	WriteError(rec, r, Validation(map[string]string{"amount": "Enter an amount."}))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", rec.Code)
	}
	e := decodeEnvelope(t, rec.Body.Bytes())
	if e.Error.Code != "validation_failed" || e.Error.Fields["amount"] != "Enter an amount." || e.RequestID != "req-1" {
		t.Fatalf("unexpected envelope: %+v", e)
	}
}

func TestWriteErrorHidesInternalDetails(t *testing.T) {
	logs := captureLogs(t)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(logging.WithRequestID(r.Context(), "req-2"))
	rec := httptest.NewRecorder()

	WriteError(rec, r, errors.New(`pq: relation "users" does not exist`))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "relation") {
		t.Fatalf("internal detail leaked to the client: %s", rec.Body.String())
	}
	if e := decodeEnvelope(t, rec.Body.Bytes()); e.Error.Code != "internal" || e.RequestID != "req-2" {
		t.Fatalf("unexpected envelope: %+v", e)
	}
	if !strings.Contains(logs.String(), "relation") || !strings.Contains(logs.String(), "req-2") {
		t.Fatalf("detail and request ID should be in the logs: %s", logs.String())
	}
}

func TestRealIP(t *testing.T) {
	cases := []struct {
		name    string
		trust   bool
		remote  string
		forward string
		want    string
	}{
		{"local uses socket", false, "127.0.0.1:5555", "203.0.113.9", "127.0.0.1"},
		{"vercel uses first forwarded", true, "10.0.0.1:443", "203.0.113.9, 10.0.0.2", "203.0.113.9"},
		{"ipv6 forwarded", true, "10.0.0.1:443", "2001:db8::1", "2001:db8::1"},
		{"garbage forwarded falls back", true, "10.0.0.1:443", "not-an-ip", "10.0.0.1"},
		{"ipv4-mapped is unmapped", false, "[::ffff:192.0.2.1]:80", "", "192.0.2.1"},
		{"forwarded zone is dropped", true, "10.0.0.1:443", "2001:db8::1%evil", "2001:db8::1"},
		{"socket zone is dropped", false, "[fe80::1%en0]:80", "", "fe80::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			h := RealIP(tc.trust)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = ClientIP(r.Context()).String()
			}))
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remote
			if tc.forward != "" {
				r.Header.Set("X-Forwarded-For", tc.forward)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got != tc.want {
				t.Fatalf("ClientIP = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestRecoverReturnsGeneric500(t *testing.T) {
	logs := captureLogs(t)
	r := chi.NewRouter()
	r.Use(RequestID, Recover)
	r.Get("/boom", func(http.ResponseWriter, *http.Request) { panic("db password is hunter2") })

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatalf("panic value leaked to the client: %s", rec.Body.String())
	}
	e := decodeEnvelope(t, rec.Body.Bytes())
	if e.Error.Code != "internal" || e.RequestID == "" || e.RequestID != rec.Header().Get("X-Request-ID") {
		t.Fatalf("unexpected envelope: %+v", e)
	}
	if !strings.Contains(logs.String(), `"stack"`) {
		t.Fatalf("stack trace should be logged: %s", logs.String())
	}
}

func TestAccessLogRecordsRoutePatternOnly(t *testing.T) {
	logs := captureLogs(t)
	r := chi.NewRouter()
	r.Use(RequestID, AccessLog)
	r.Get("/accounts/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })

	req := httptest.NewRequest(http.MethodGet, "/accounts/1234-secret-id", nil)
	req.Header.Set("Cookie", "__Host-sb_session=session-secret")
	r.ServeHTTP(httptest.NewRecorder(), req)

	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("access log is not one JSON line: %s", logs.String())
	}
	if line["route"] != "/accounts/{id}" || line["method"] != "GET" || line["status"] != float64(418) || line["request_id"] == nil {
		t.Fatalf("unexpected access log: %v", line)
	}
	if _, ok := line["duration_ms"]; !ok {
		t.Fatalf("duration missing: %v", line)
	}
	if strings.Contains(logs.String(), "1234-secret-id") || strings.Contains(logs.String(), "session-secret") {
		t.Fatalf("raw path or cookie leaked into the access log: %s", logs.String())
	}
}

func TestCrossOriginBlocksCrossSiteWrites(t *testing.T) {
	h := RequestID(CrossOrigin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	cases := []struct {
		name, method, fetchSite, origin string
		want                            int
	}{
		{"same-origin POST", http.MethodPost, "same-origin", "", http.StatusNoContent},
		{"cross-site POST", http.MethodPost, "cross-site", "", http.StatusForbidden},
		{"same-site POST from a sibling subdomain", http.MethodPost, "same-site", "", http.StatusForbidden},
		{"cross-site DELETE", http.MethodDelete, "cross-site", "", http.StatusForbidden},
		{"foreign Origin, no Sec-Fetch-Site", http.MethodPost, "", "https://evil.example", http.StatusForbidden},
		{"cross-site GET is a read", http.MethodGet, "cross-site", "", http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://bank.example/api/x", nil)
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusForbidden {
				if e := decodeEnvelope(t, rec.Body.Bytes()); e.Error.Code != "forbidden" || e.RequestID == "" {
					t.Fatalf("unexpected envelope: %+v", e)
				}
			}
		})
	}
}

func TestRequestIDIsFreshUUID(t *testing.T) {
	var seen []string
	h := RequestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = append(seen, logging.RequestID(r.Context()))
	}))
	for range 2 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Request-ID", "attacker-chosen")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Header().Get("X-Request-ID") != seen[len(seen)-1] {
			t.Fatal("header and context request IDs differ")
		}
	}
	for _, id := range seen {
		if id == "attacker-chosen" || len(id) != 36 || id[14] != '4' {
			t.Fatalf("not a fresh v4 UUID: %q", id)
		}
	}
	if seen[0] == seen[1] {
		t.Fatal("request IDs repeat")
	}
}
