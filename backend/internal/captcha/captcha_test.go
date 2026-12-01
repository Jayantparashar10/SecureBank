package captcha

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const realSecret = "0x4AAAAAAA-not-a-real-secret"

// fakeSiteverify stands in for Cloudflare and records what it was sent.
type fakeSiteverify struct {
	srv   *httptest.Server
	calls atomic.Int32
	form  atomic.Value // url.Values of the last call
}

func newFake(t *testing.T, status int, body string, delay time.Duration) *fakeSiteverify {
	t.Helper()
	f := &fakeSiteverify{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		_ = r.ParseForm()
		f.form.Store(r.PostForm)
		time.Sleep(delay)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSiteverify) verifier(secret string) *Verifier {
	v := New(secret, "securebank.vercel.app")
	v.endpoint = f.srv.URL
	v.client = &http.Client{Timeout: 200 * time.Millisecond}
	return v
}

var ip = netip.MustParseAddr("203.0.113.5")

func TestVerifyOutcomes(t *testing.T) {
	cases := []struct {
		name     string
		secret   string
		status   int
		body     string
		delay    time.Duration
		accepted bool
		rejected bool // ErrRejected, as opposed to "check could not run"
	}{
		{"success for our hostname", realSecret, 200, `{"success":true,"hostname":"securebank.vercel.app"}`, 0, true, false},
		{"token minted for another site", realSecret, 200, `{"success":true,"hostname":"evil.example"}`, 0, false, true},
		{"success without hostname", realSecret, 200, `{"success":true}`, 0, false, true},
		{"rejected token", realSecret, 200, `{"success":false,"error-codes":["invalid-input-response"]}`, 0, false, true},
		{"already spent", realSecret, 200, `{"success":false,"error-codes":["timeout-or-duplicate"]}`, 0, false, true},
		{"test secret skips hostname", "1x0000000000000000000000000000000AA", 200, `{"success":true,"hostname":"example.com"}`, 0, true, false},
		{"cloudflare error status fails closed", realSecret, 500, `oops`, 0, false, false},
		{"malformed reply fails closed", realSecret, 200, `{"success":tr`, 0, false, false},
		{"timeout fails closed", realSecret, 200, `{"success":true,"hostname":"securebank.vercel.app"}`, time.Second, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.status, tc.body, tc.delay)
			err := f.verifier(tc.secret).Verify(context.Background(), "token-from-widget", ip)
			if tc.accepted != (err == nil) {
				t.Fatalf("accepted = %v (err %v), want %v", err == nil, err, tc.accepted)
			}
			if tc.rejected != errors.Is(err, ErrRejected) {
				t.Fatalf("errors.Is(err, ErrRejected) = %v (err %v), want %v", errors.Is(err, ErrRejected), err, tc.rejected)
			}
		})
	}
}

func TestVerifySendsSecretTokenAndIP(t *testing.T) {
	f := newFake(t, 200, `{"success":true,"hostname":"securebank.vercel.app"}`, 0)
	if err := f.verifier(realSecret).Verify(context.Background(), "token-from-widget", ip); err != nil {
		t.Fatal(err)
	}
	form := f.form.Load().(interface{ Get(string) string })
	if form.Get("secret") != realSecret || form.Get("response") != "token-from-widget" || form.Get("remoteip") != "203.0.113.5" {
		t.Fatalf("siteverify got secret=%q response=%q remoteip=%q", form.Get("secret"), form.Get("response"), form.Get("remoteip"))
	}
}

func TestVerifyRejectsBadTokensWithoutCallingCloudflare(t *testing.T) {
	f := newFake(t, 200, `{"success":true,"hostname":"securebank.vercel.app"}`, 0)
	v := f.verifier(realSecret)
	for _, token := range []string{"", strings.Repeat("a", 2049)} {
		if err := v.Verify(context.Background(), token, ip); !errors.Is(err, ErrRejected) {
			t.Errorf("token of length %d: got %v, want ErrRejected", len(token), err)
		}
	}
	if n := f.calls.Load(); n != 0 {
		t.Fatalf("Cloudflare was called %d times for tokens that can't be valid", n)
	}
}

// TestCloudflareTestSecretsLive calls the real siteverify API with Cloudflare's
// documented test secrets and dummy token. Opt in with TEST_TURNSTILE_LIVE=1
// (CI does), so the suite still passes offline.
func TestCloudflareTestSecretsLive(t *testing.T) {
	if os.Getenv("TEST_TURNSTILE_LIVE") != "1" {
		t.Skip("set TEST_TURNSTILE_LIVE=1 to call Cloudflare's siteverify with its test secrets")
	}
	const dummyToken = "XXXX.DUMMY.TOKEN.XXXX"
	cases := []struct {
		secret string
		pass   bool
	}{
		{"1x0000000000000000000000000000000AA", true},  // always passes
		{"2x0000000000000000000000000000000AA", false}, // always fails
		{"3x0000000000000000000000000000000AA", false}, // token already spent
	}
	for _, tc := range cases {
		t.Run(tc.secret[:2], func(t *testing.T) {
			err := New(tc.secret, "securebank.vercel.app").Verify(context.Background(), dummyToken, ip)
			if tc.pass && err != nil {
				t.Fatalf("always-pass secret: %v", err)
			}
			if !tc.pass && !errors.Is(err, ErrRejected) {
				t.Fatalf("got %v, want ErrRejected", err)
			}
		})
	}
}
