package breach

import (
	"context"
	"crypto/sha1" //nolint:gosec // matches the code under test
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func suffixOf(password string) (prefix, suffix string) {
	sum := sha1.Sum([]byte(password)) //nolint:gosec // matches the code under test
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	return h[:5], h[5:]
}

func fake(t *testing.T, body string, status int, seen *http.Request) *Checker {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = *r.Clone(context.Background())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &Checker{endpoint: srv.URL + "/range/", client: srv.Client()}
}

func TestBreachedFindsTheSuffix(t *testing.T) {
	const pw = "correct horse battery staple"
	prefix, suffix := suffixOf(pw)
	var seen http.Request
	c := fake(t, "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"+suffix+":42\r\nFFFFF0000000000000000000000000000000:0\r\n", 200, &seen)

	got, err := c.Breached(context.Background(), pw)
	if err != nil || !got {
		t.Fatalf("Breached = %v, %v; want true", got, err)
	}
	if seen.URL.Path != "/range/"+prefix {
		t.Fatalf("requested %s, want only the 5-character prefix %s", seen.URL.Path, prefix)
	}
	if seen.Header.Get("Add-Padding") != "true" || seen.Header.Get("User-Agent") == "" {
		t.Fatalf("headers: Add-Padding=%q User-Agent=%q", seen.Header.Get("Add-Padding"), seen.Header.Get("User-Agent"))
	}
	if strings.Contains(seen.URL.String(), suffix) || strings.Contains(seen.URL.String(), "horse") {
		t.Fatal("more than the hash prefix was sent")
	}
}

func TestPaddingAndOtherSuffixesAreNotMatches(t *testing.T) {
	const pw = "a perfectly unique passphrase 91"
	_, suffix := suffixOf(pw)
	var seen http.Request
	// The password's own suffix appears only as a padding line (count 0).
	c := fake(t, "0018A45C4D1DEF81644B54AB7F969B88D65:3\n"+suffix+":0\n", 200, &seen)
	if got, err := c.Breached(context.Background(), pw); err != nil || got {
		t.Fatalf("Breached = %v, %v; want false", got, err)
	}
}

func TestServiceErrorsAreReported(t *testing.T) {
	var seen http.Request
	if _, err := fake(t, "busy", 503, &seen).Breached(context.Background(), "x"); err == nil {
		t.Fatal("a 503 should be an error, not a clean result")
	}
}

// TestPwnedPasswordsLive calls the real API. Opt in with TEST_HIBP_LIVE=1.
func TestPwnedPasswordsLive(t *testing.T) {
	if os.Getenv("TEST_HIBP_LIVE") != "1" {
		t.Skip("set TEST_HIBP_LIVE=1 to query the real Pwned Passwords API")
	}
	c := New()
	if got, err := c.Breached(context.Background(), "Password123!"); err != nil || !got {
		t.Fatalf("Password123! breached = %v, %v; want true", got, err)
	}
	if got, err := c.Breached(context.Background(), "zq8-Unlikely-Passphrase-For-SecureBank-7f3k"); err != nil || got {
		t.Fatalf("random passphrase breached = %v, %v; want false", got, err)
	}
}
