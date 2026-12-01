package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
)

// env is what every case uses: the API, Mailpit and the local database.
type env struct {
	base    string
	mailpit string
	db      *pgxpool.Pool
	ip      string // the API sees the suite as this client IP
}

// person is a signed-in fixture user.
type person struct {
	email      string
	customerID string
	id         uuid.UUID
	password   string
	pin        string
	account    uuid.UUID
	c          *client

	mu       sync.Mutex
	totpKey  string
	lastStep int64
}

// ---- database setup (never an attack: it only resets fixture state) ----

func (e *env) exec(sql string, args ...any) error {
	_, err := e.db.Exec(context.Background(), sql, args...)
	return err
}

// resetIPLimits clears the API's per-IP counters for the suite's own IP, so
// the suite's setup traffic doesn't spend the budget an attack case tests.
func (e *env) resetIPLimits(policies ...string) error {
	keys := make([]string, len(policies))
	for i, p := range policies {
		keys[i] = p + ":" + e.ip
	}
	return e.exec("DELETE FROM rate_limits WHERE key = ANY($1)", keys)
}

// pickCustomers picks n seeded customers that can still send a transfer this
// hour and have enough money for the suite's small transfers.
func (e *env) pickCustomers(n int) ([]string, error) {
	rows, err := e.db.Query(context.Background(), `
	    SELECT u.email FROM users u JOIN accounts a ON a.user_id = u.id
	    WHERE u.email LIKE 'seed.customer%@example.com' AND u.status = 'active' AND a.status = 'active'
	      AND a.balance_paise >= 100000
	      AND (SELECT count(*) FROM transfers t WHERE t.initiated_by = u.id AND t.status IN ('completed', 'held')
	           AND t.created_at > now() - interval '1 hour') < 3
	      AND EXISTS (SELECT 1 FROM payees p JOIN accounts pa ON pa.id = p.payee_account_id
	                  WHERE p.owner_user_id = u.id AND p.status = 'active' AND pa.status = 'active')
	    ORDER BY random() LIMIT $1`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if len(out) < n {
		return nil, fmt.Errorf("only %d usable seeded customers (need %d); run cmd/seed or wait an hour", len(out), n)
	}
	return out, rows.Err()
}

// prepare resets a seeded user so this run can sign in: a new random
// password, no authenticator (the next sign-in enrols one through the real
// re-enrolment flow), no lockout, and fresh code and lookup counters.
func (e *env) prepare(email string) (*person, error) {
	p := &person{email: email, password: "attack-suite-" + strings.ReplaceAll(uuid.NewString(), "-", ""), c: newClient(e.base)}
	ctx := context.Background()
	if err := e.db.QueryRow(ctx, `SELECT u.id, u.customer_id, COALESCE(a.id, '00000000-0000-0000-0000-000000000000')
	    FROM users u LEFT JOIN accounts a ON a.user_id = u.id WHERE u.email = $1`, email).Scan(&p.id, &p.customerID, &p.account); err != nil {
		return nil, fmt.Errorf("seeded user %s: %w", email, err)
	}
	hash, err := argon2id.CreateHash(p.password, &argon2id.Params{Memory: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	if err != nil {
		return nil, err
	}
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{"UPDATE users SET password_hash = $2 WHERE id = $1", []any{p.id, hash}},
		{"DELETE FROM recovery_codes WHERE user_id = $1", []any{p.id}},
		{"DELETE FROM totp_credentials WHERE user_id = $1", []any{p.id}},
		{"DELETE FROM login_events WHERE customer_id_attempted = $1", []any{p.customerID}},
		{"DELETE FROM otp_challenges WHERE user_id = $1", []any{p.id}},
		{"UPDATE transaction_pins SET failed_count = 0 WHERE user_id = $1", []any{p.id}},
		{"DELETE FROM rate_limits WHERE key = ANY($1)", []any{[]string{"forgot_password:" + p.customerID, "payee_lookup:" + p.id.String()}}},
	} {
		if err := e.exec(s.sql, s.args...); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// ---- Mailpit ----

type mailpitMessage struct {
	ID string `json:"ID"`
}

func (e *env) messageIDs(email string) (map[string]bool, error) {
	res, err := http.Get(e.mailpit + "/api/v1/search?query=" + url.QueryEscape(`to:"`+email+`"`))
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	var v struct {
		Messages []mailpitMessage `json:"messages"`
	}
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, m := range v.Messages {
		ids[m.ID] = true
	}
	return ids, nil
}

var codeRE = regexp.MustCompile(`<strong>(\d{6})</strong>`)

// newCode waits for an email to `email` that wasn't in `seen` and returns its code.
func (e *env) newCode(email string, seen map[string]bool) (string, error) {
	for range 100 {
		ids, err := e.messageIDs(email)
		if err != nil {
			return "", err
		}
		for id := range ids {
			if seen[id] {
				continue
			}
			res, err := http.Get(e.mailpit + "/api/v1/message/" + id)
			if err != nil {
				return "", err
			}
			var m struct {
				HTML string `json:"HTML"`
			}
			err = json.NewDecoder(res.Body).Decode(&m)
			_ = res.Body.Close()
			if err != nil {
				return "", err
			}
			if c := codeRE.FindStringSubmatch(m.HTML); c != nil {
				return c[1], nil
			}
			seen[id] = true // a new email without a code (an alert)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", fmt.Errorf("no code emailed to %s", email)
}

// withCode runs action (which makes the API email a code) and returns its response and the code.
func (e *env) withCode(email string, action func() resp) (resp, string, error) {
	seen, err := e.messageIDs(email)
	if err != nil {
		return resp{}, "", err
	}
	r := action()
	if r.status >= 300 {
		return r, "", fmt.Errorf("%s: %s", email, r)
	}
	code, err := e.newCode(email, seen)
	return r, code, err
}

// ---- authenticator ----

// code returns the authenticator code for the next unused 30 s step (each
// step is accepted once), waiting for it like a person with the app would.
func (p *person) code() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for time.Now().Unix()/30 <= p.lastStep {
		time.Sleep(250 * time.Millisecond)
	}
	p.lastStep = time.Now().Unix() / 30
	c, err := totp.GenerateCode(p.totpKey, time.Unix(p.lastStep*30, 0))
	if err != nil {
		panic(err)
	}
	return c
}

// ---- sign-in flows (all over HTTP) ----

// enrol signs a prepared user in: password, the re-enrolment email code, a
// new authenticator, then the full session the confirm completes.
func (e *env) enrol(p *person) error {
	var login struct {
		Next        string `json:"next"`
		ChallengeID string `json:"challenge_id"`
	}
	r, code, err := e.withCode(p.email, func() resp {
		return p.c.post("/api/auth/login", map[string]string{"customer_id": p.customerID, "password": p.password})
	})
	if err != nil {
		return err
	}
	if err := r.decode(&login); err != nil || login.Next != "totp_enroll" {
		return fmt.Errorf("%s: login next = %q, want totp_enroll", p.email, login.Next)
	}
	if r := p.c.post("/api/auth/login/verify-email", map[string]string{"challenge_id": login.ChallengeID, "otp": code}); r.status != http.StatusOK {
		return fmt.Errorf("%s: verify-email %s", p.email, r)
	}
	return e.newAuthenticator(p)
}

func (e *env) newAuthenticator(p *person) error {
	r := p.c.post("/api/onboarding/totp/start", nil)
	var start struct {
		ManualKey string `json:"manual_key"`
	}
	if err := r.decode(&start); err != nil || start.ManualKey == "" {
		return fmt.Errorf("%s: totp start %s", p.email, r)
	}
	p.totpKey = start.ManualKey
	if r := p.c.post("/api/onboarding/totp/confirm", map[string]string{"code": p.code()}); r.status != http.StatusOK {
		return fmt.Errorf("%s: totp confirm %s", p.email, r)
	}
	return nil
}

// signIn is a normal sign-in on a new client (password, then authenticator).
func (e *env) signIn(p *person) (*client, error) {
	c := newClient(e.base)
	if r := c.post("/api/auth/login", map[string]string{"customer_id": p.customerID, "password": p.password}); r.status != http.StatusOK {
		return nil, fmt.Errorf("%s: login %s", p.email, r)
	}
	if r := c.post("/api/auth/login/totp", map[string]string{"code": p.code()}); r.status != http.StatusOK {
		return nil, fmt.Errorf("%s: login totp %s", p.email, r)
	}
	return c, nil
}

// setPIN gives the customer a known PIN through the real change_pin flow
// (a fresh authenticator code and an email code; no current PIN needed).
func (e *env) setPIN(p *person) error {
	p.pin = "246813"
	r, code, err := e.withCode(p.email, func() resp { return p.c.post("/api/me/otp", map[string]string{"purpose": "change_pin"}) })
	if err != nil {
		return err
	}
	var ch struct {
		ChallengeID string `json:"challenge_id"`
	}
	_ = r.decode(&ch)
	if r := p.c.post("/api/me/pin", map[string]string{"totp_code": p.code(), "challenge_id": ch.ChallengeID, "otp": code, "new_pin": p.pin}); r.status != http.StatusNoContent {
		return fmt.Errorf("%s: set PIN %s", p.email, r)
	}
	return nil
}

// register opens a brand-new customer up to the KYC step, over HTTP.
func (e *env) register(name string) (*person, error) {
	p := &person{email: "attack." + strings.ReplaceAll(uuid.NewString()[:13], "-", "") + "@example.test",
		password: "attack-suite-" + strings.ReplaceAll(uuid.NewString(), "-", ""), c: newClient(e.base)}
	r, code, err := e.withCode(p.email, func() resp {
		return p.c.post("/api/auth/register", map[string]string{"full_name": name, "email": p.email, "mobile": "9876543210",
			"password": p.password, "captcha_token": "XXXX.DUMMY.TOKEN.XXXX"})
	})
	if err != nil {
		return nil, err
	}
	var ch struct {
		ChallengeID string `json:"challenge_id"`
	}
	_ = r.decode(&ch)
	if r := p.c.post("/api/onboarding/email/verify", map[string]string{"challenge_id": ch.ChallengeID, "otp": code}); r.status != http.StatusOK {
		return nil, fmt.Errorf("verify email %s", r)
	}
	if err := e.newAuthenticator(p); err != nil {
		return nil, err
	}
	p.pin = "246813"
	if r := p.c.post("/api/onboarding/pin", map[string]string{"pin": p.pin, "pin_confirm": p.pin}); r.status != http.StatusNoContent {
		return nil, fmt.Errorf("set PIN %s", r)
	}
	return p, nil
}

// ---- audit log ----

// audited lists the audit entries a request wrote, as "action:reason".
func (e *env) audited(rid string) []string {
	if rid == "" {
		return nil
	}
	rows, err := e.db.Query(context.Background(),
		`SELECT action || ':' || COALESCE(details->>'reason', '') FROM audit_log WHERE request_id = $1 ORDER BY seq`, rid)
	if err != nil {
		return []string{"(query failed: " + err.Error() + ")"}
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

var errSkip = errors.New("skipped")
