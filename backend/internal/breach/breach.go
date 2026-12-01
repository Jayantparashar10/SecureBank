// Package breach checks passwords against Have I Been Pwned's Pwned Passwords
// range API using k-anonymity: only the first 5 hex characters of the
// password's SHA-1 hash leave the server, so neither the password nor its full
// hash is ever sent.
package breach

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // G505: the HIBP range API is defined on SHA-1; not used to protect anything
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const rangeURL = "https://api.pwnedpasswords.com/range/"

// Checker queries the range API.
type Checker struct {
	endpoint string
	client   *http.Client
}

// New returns a Checker with a 5-second timeout.
func New() *Checker {
	return &Checker{endpoint: rangeURL, client: &http.Client{Timeout: 5 * time.Second}}
}

// Breached reports whether password appears in known data breaches. An error
// means the check could not run; the caller decides what to do (registration
// accepts the password and logs a warning).
func (c *Checker) Breached(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) //nolint:gosec // G401: required by the HIBP API, see the import
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := hash[:5], hash[5:]

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+prefix, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true") // response size no longer hints at the prefix
	req.Header.Set("User-Agent", "SecureBank-capstone-password-check")

	resp, err := c.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("pwned passwords: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("pwned passwords: status %d", resp.StatusCode)
	}

	// Lines look like "SUFFIX:COUNT". Padding lines have a count of 0.
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 4<<20))
	for sc.Scan() {
		s, count, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if ok && s == suffix && count != "0" {
			return true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("pwned passwords: %w", err)
	}
	return false, nil
}
