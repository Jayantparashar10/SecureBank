// Package captcha verifies Cloudflare Turnstile tokens server-side. The
// browser only renders the widget; a token proves nothing until this check
// passes. Verification fails closed: if Cloudflare can't be reached, the token
// is not accepted.
package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	siteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	maxTokenLen   = 2048 // Cloudflare's documented maximum
)

// ErrRejected means Turnstile did not accept the token. Other errors from
// Verify mean the check itself could not run; callers treat both as "not verified".
var ErrRejected = errors.New("captcha token rejected")

// Cloudflare's documented test secrets (always pass, always fail, already
// spent). They accept only the dummy token and always report hostname
// "example.com", so the hostname check is skipped for them. Config must refuse
// them when APP_ENV=production.
var testSecrets = map[string]bool{
	"1x0000000000000000000000000000000AA": true,
	"2x0000000000000000000000000000000AA": true,
	"3x0000000000000000000000000000000AA": true,
}

// IsTestSecret reports whether secret is one of Cloudflare's test secrets.
func IsTestSecret(secret string) bool { return testSecrets[secret] }

// Verifier checks tokens against the siteverify API.
type Verifier struct {
	secret   string
	hostname string // our domain; a token minted for another site is refused
	endpoint string
	client   *http.Client
}

// New returns a Verifier for TURNSTILE_SECRET_KEY and the site's hostname
// (the host of PUBLIC_BASE_URL).
func New(secret, hostname string) *Verifier {
	return &Verifier{
		secret:   secret,
		hostname: hostname,
		endpoint: siteverifyURL,
		client:   &http.Client{Timeout: 5 * time.Second},
	}
}

// Verify returns nil only if Turnstile confirms the token was issued for our
// hostname and hasn't been used before (tokens are single-use, valid 5 minutes).
func (v *Verifier) Verify(ctx context.Context, token string, remoteIP netip.Addr) error {
	if token == "" || len(token) > maxTokenLen {
		return ErrRejected
	}
	form := url.Values{"secret": {v.secret}, "response": {token}}
	if remoteIP.IsValid() {
		form.Set("remoteip", remoteIP.String())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("turnstile siteverify: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("turnstile siteverify: status %d", resp.StatusCode)
	}

	var result struct {
		Success  bool   `json:"success"`
		Hostname string `json:"hostname"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result); err != nil {
		return fmt.Errorf("turnstile siteverify: %w", err)
	}
	if !result.Success {
		return ErrRejected
	}
	if !IsTestSecret(v.secret) && result.Hostname != v.hostname {
		return ErrRejected
	}
	return nil
}
