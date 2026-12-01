package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"securebank/internal/mail"
	"securebank/internal/platform/crypto"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

const testPassword = "a long unique login passphrase 7"

type customer struct {
	id         uuid.UUID
	customerID string
	email      string
	totpKey    string
	recovery   []string
}

// useClock makes the authenticator read e.clock, which nextCode advances one
// 30 s step per call, so every login code is fresh (no replay rejections).
func (e *env) useClock() {
	e.clock = time.Now().Add(10 * time.Minute)
	e.authn.now = func() time.Time { return e.clock }
}

func (e *env) nextCode(t *testing.T, key string) string {
	e.clock = e.clock.Add(30 * time.Second)
	return codeAt(t, key, e.clock)
}

// newCustomer creates a user with a verified email, the given status and, if
// withTOTP, a confirmed authenticator.
func (e *env) newCustomer(t *testing.T, status string, withTOTP bool) customer {
	t.Helper()
	ctx := context.Background()
	hash, err := crypto.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	c := customer{customerID: testdb.CustomerID(t, e.pool), email: newEmail()}
	u, err := store.New(e.pool).CreateUser(ctx, store.CreateUserParams{CustomerID: c.customerID, Role: "customer",
		FullName: "Meera Iyer", Email: c.email, Mobile: "9876543210", PasswordHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	c.id = u.ID
	if _, err := e.pool.Exec(ctx, "UPDATE users SET status = $2, email_verified_at = now() WHERE id = $1", u.ID, status); err != nil {
		t.Fatal(err)
	}
	if withTOTP {
		enr, err := e.authn.Start(ctx, u.ID, c.customerID)
		if err != nil {
			t.Fatal(err)
		}
		c.totpKey = enr.ManualKey
		if c.recovery, err = e.authn.Confirm(ctx, u.ID, e.nextCode(t, c.totpKey), nil); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func unknownID(t *testing.T, e *env) string {
	for {
		id := "SB" + crypto.RandomDigits(8)
		var n int
		_ = e.pool.QueryRow(context.Background(), "SELECT count(*) FROM users WHERE customer_id = $1", id).Scan(&n)
		if n == 0 {
			return id
		}
	}
}

func (b *browser) login(customerID, password, captcha string) *httptest.ResponseRecorder {
	b.t.Helper()
	rec := b.send(http.MethodPost, "/api/auth/login", map[string]string{"customer_id": customerID, "password": password, "captcha_token": captcha})
	if rec.Code == http.StatusOK {
		b.refreshCSRF()
	}
	return rec
}

func (b *browser) secondFactor(field, value string) *httptest.ResponseRecorder {
	b.t.Helper()
	rec := b.send(http.MethodPost, "/api/auth/login/totp", map[string]string{field: value})
	if rec.Code == http.StatusOK {
		b.refreshCSRF()
	}
	return rec
}

// device returns the browser's device cookie, if any.
func (b *browser) device() *http.Cookie { return b.cookies[DeviceCookieName] }

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) (code, message string) {
	t.Helper()
	var out struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Error.Code, out.Error.Message
}

func (b *browser) me() (int, map[string]any) {
	rec := b.send(http.MethodGet, "/api/auth/me", nil)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *env) waitForMail(t *testing.T, addr string, tmpl mail.Template) {
	t.Helper()
	for range 100 {
		for _, m := range e.mailer.to(addr) {
			if m.template == tmpl {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %s email to %s", tmpl, addr)
}

func (e *env) count(t *testing.T, addr string, tmpl mail.Template) int {
	n := 0
	for _, m := range e.mailer.to(addr) {
		if m.template == tmpl {
			n++
		}
	}
	return n
}

// ---- Unknown IDs and wrong passwords are indistinguishable ----

// shape is everything a client can observe about a response except its timing.
func shape(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	delete(body, "request_id")
	raw, _ := json.Marshal(body)
	var headers []string
	for k := range rec.Header() {
		if k != "X-Request-Id" && k != "Set-Cookie" {
			headers = append(headers, k+"="+rec.Header().Get(k))
		}
	}
	slices.Sort(headers)
	_, cookie := rec.Header()["Set-Cookie"]
	return fmt.Sprintf("%d %s %v cookie=%v", rec.Code, raw, headers, cookie)
}

func TestUnknownIDAndWrongPasswordLookTheSame(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	real := e.newCustomer(t, "active", true)
	unknown := unknownID(t, e)
	rb, ub := e.browser(t), e.browser(t)

	// Attempts 1–2: generic 401. 3: 401 captcha_required. 4 without CAPTCHA:
	// refused. 4 with CAPTCHA: 401. 5: 423 locked. 6, even the right password: 423.
	steps := []struct{ password, captcha, wantCode string }{
		{"wrong password 1", "", "unauthenticated"},
		{"wrong password 2", "", "unauthenticated"},
		{"wrong password 3", "", "captcha_required"},
		{"wrong password 4", "", "captcha_required"},
		{"wrong password 4", "token", "captcha_required"},
		{"wrong password 5", "token", "locked"},
		{testPassword, "token", "locked"},
	}
	for i, s := range steps {
		r := rb.login(real.customerID, s.password, s.captcha)
		u := ub.login(unknown, s.password, s.captcha)
		if got, _ := errorOf(t, r); got != s.wantCode {
			t.Fatalf("step %d real account: %s, want %s", i+1, shape(t, r), s.wantCode)
		}
		if shape(t, r) != shape(t, u) {
			t.Fatalf("step %d differs:\nreal:    %s\nunknown: %s", i+1, shape(t, r), shape(t, u))
		}
	}
}

func TestUnknownIDTakesAsLongAsAWrongPassword(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	real := e.newCustomer(t, "active", true)
	unknown := unknownID(t, e)
	b := e.browser(t)
	timeIt := func(id string) time.Duration {
		start := time.Now()
		b.login(id, "wrong password", "")
		d := time.Since(start)
		_, _ = e.pool.Exec(context.Background(), "DELETE FROM login_events WHERE customer_id_attempted = $1", id) // stay below CAPTCHA and lock
		return d
	}
	var realD, unknownD []time.Duration
	for range 7 {
		realD = append(realD, timeIt(real.customerID))
		unknownD = append(unknownD, timeIt(unknown))
	}
	slices.Sort(realD)
	slices.Sort(unknownD)
	ratio := float64(unknownD[3]) / float64(realD[3])
	if ratio < 0.5 || ratio > 2 {
		t.Fatalf("median unknown ID %v vs wrong password %v (ratio %.2f): a password hash is skipped on one path", unknownD[3], realD[3], ratio)
	}
}

// ---- The 5th failure locks ----

func TestFifthFailureLocksForFifteenMinutesAndEmailsTheOwner(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	for i := 1; i <= 4; i++ {
		b.login(c.customerID, "wrong", "token")
	}
	rec := b.login(c.customerID, "wrong", "token")
	code, msg := errorOf(t, rec)
	retry, _ := strconv.Atoi(rec.Header().Get("Retry-After"))
	// The lock runs from when the 5th failure was recorded, before its
	// password hash, so a loaded run (-race, packages in parallel) shows less.
	if rec.Code != http.StatusLocked || code != "locked" || !strings.Contains(msg, "IST") || retry < 780 || retry > 900 {
		t.Fatalf("5th failure = %d %q Retry-After %d; want 423 with the unlock time and ~900 s", rec.Code, msg, retry)
	}
	e.waitForMail(t, c.email, mail.AccountLocked)
	if rec := b.login(c.customerID, testPassword, "token"); rec.Code != http.StatusLocked {
		t.Fatalf("right password while locked = %d, want 423", rec.Code)
	}

	// 16 minutes later the lock is over.
	if _, err := e.pool.Exec(context.Background(), "UPDATE login_events SET created_at = created_at - interval '16 minutes' WHERE customer_id_attempted = $1", c.customerID); err != nil {
		t.Fatal(err)
	}
	if rec := b.login(c.customerID, testPassword, "token"); rec.Code != http.StatusOK {
		t.Fatalf("after the lock = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if n := e.count(t, c.email, mail.AccountLocked); n != 1 {
		t.Fatalf("%d lock emails, want 1", n)
	}
	// Failures, the lockout and the refusal while locked are security events
	// (the last right password only reaches the second step, which records success).
	want := "login_failed:bad_password,login_failed:bad_password,login_failed:bad_password,login_failed:bad_password," +
		"login_failed:bad_password,login_locked:,login_refused:locked"
	if got := e.auditTrail(t, c.customerID); got != want {
		t.Fatalf("audit\n got %s\nwant %s", got, want)
	}
}

func TestCaptchaIsRequiredAfterThreeFailures(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	for range 3 {
		b.login(c.customerID, "wrong", "")
	}
	if rec := b.login(c.customerID, testPassword, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("right password without CAPTCHA after 3 failures = %d, want 401", rec.Code)
	}
	e.captcha.reject = true
	if rec := b.login(c.customerID, testPassword, "bad-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("rejected CAPTCHA = %d, want 401", rec.Code)
	}
	e.captcha.reject = false
	// CAPTCHA refusals are not password failures, so the account is not locked by them.
	if rec := b.login(c.customerID, testPassword, "token"); rec.Code != http.StatusOK {
		t.Fatalf("right password with CAPTCHA = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if got := e.auditTrail(t, c.customerID); !strings.HasSuffix(got, "login_refused:captcha_required,login_refused:captcha_required") {
		t.Fatalf("audit %s", got)
	}
}

// Unknown customer IDs leave the same security events as real ones.
func TestUnknownIDFailuresAreAuditedLikeRealOnes(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	id := unknownID(t, e)
	b := e.browser(t)
	b.login(c.customerID, "wrong", "")
	b.login(id, "wrong", "")
	if real, unknown := e.auditTrail(t, c.customerID), e.auditTrail(t, id); real != "login_failed:bad_password" || unknown != real {
		t.Fatalf("real ID %q, unknown ID %q", real, unknown)
	}
}

// auditTrail lists the audit actions (with their reason detail) about a target, oldest first.
func (e *env) auditTrail(t *testing.T, target string) string {
	t.Helper()
	rows, err := e.pool.Query(context.Background(), "SELECT action || ':' || COALESCE(details->>'reason', '') FROM audit_log WHERE target_id = $1 ORDER BY seq", target)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func TestSimultaneousGuessesAreCountedOneByOne(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	// Four failures first: only one more password may be checked before the lock.
	first := e.browser(t)
	for range 4 {
		first.login(c.customerID, "wrong", "token")
	}
	// Browsers (with CSRF tokens) first, then every attempt released at once.
	browsers := make([]*browser, 20)
	for i := range browsers {
		browsers[i] = e.browser(t)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			b.login(c.customerID, fmt.Sprintf("wrong %d", i), "token")
		}()
	}
	close(start)
	wg.Wait()
	var failures, locked int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE outcome = 'bad_password'), count(*) FILTER (WHERE outcome = 'locked')
		FROM login_events WHERE customer_id_attempted = $1`, c.customerID).Scan(&failures, &locked)
	if failures != 5 || locked != 19 {
		t.Fatalf("%d passwords checked and %d refused as locked; want 5 and 19", failures, locked)
	}
}

func TestWrongAuthenticatorCodesCountTowardTheLock(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	if rec := b.login(c.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("login = %d", rec.Code)
	}
	wrong := "000000"
	for i := 1; i <= 4; i++ {
		if rec := b.secondFactor("code", wrong); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("wrong code %d = %d, want 422", i, rec.Code)
		}
	}
	if rec := b.secondFactor("code", wrong); rec.Code != http.StatusLocked {
		t.Fatalf("5th wrong code = %d, want 423", rec.Code)
	}
	b.refreshCSRF() // the ended session took its CSRF token with it
	if rec := b.secondFactor("code", e.nextCode(t, c.totpKey)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after the lock the half-finished sign-in should be gone: %d, want 401", rec.Code)
	}
	if rec := e.browser(t).login(c.customerID, testPassword, "token"); rec.Code != http.StatusLocked {
		t.Fatalf("new sign-in while locked = %d, want 423", rec.Code)
	}
}

func TestLoginRateLimitIsTwentyPerFifteenMinutesPerIP(t *testing.T) {
	e := newEnv(t)
	b := e.browser(t)
	for i := 1; i <= 20; i++ {
		if rec := b.login(unknownID(t, e), "wrong", ""); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d rate-limited", i)
		}
	}
	if rec := b.login(unknownID(t, e), "wrong", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("21st attempt = %d, want 429", rec.Code)
	}
}

// ---- Second factor, devices and the session ----

func TestFullLoginAndNewDeviceAlert(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	before := b.cookie.Value

	rec := b.login(c.customerID, testPassword, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"next":"totp"`) {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	if b.cookie.Value == before {
		t.Fatal("session ID not renewed after the password")
	}
	if status, _ := b.me(); status != http.StatusUnauthorized {
		t.Fatalf("/auth/me at pre-2FA = %d, want 401", status)
	}

	rec = b.secondFactor("code", e.nextCode(t, c.totpKey))
	var out struct {
		User          map[string]any           `json:"user"`
		PreviousLogin *struct{ At, IP string } `json:"previous_login"`
		NewDevice     bool                     `json:"new_device"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.User["customer_id"] != c.customerID || !out.NewDevice || out.PreviousLogin != nil {
		t.Fatalf("second factor = %d %s", rec.Code, rec.Body.String())
	}
	dev := b.device()
	if dev == nil || !dev.Secure || !dev.HttpOnly || dev.SameSite != http.SameSiteStrictMode || dev.Path != "/" || dev.MaxAge < 86400 {
		t.Fatalf("device cookie = %+v", dev)
	}
	status, me := b.me()
	if status != http.StatusOK || me["auth_level"] != "full" || me["onboarding_step"] != nil || me["previous_login"] != nil {
		t.Fatalf("/auth/me = %d %v (first sign-in: no previous one)", status, me)
	}
	e.waitForMail(t, c.email, mail.NewDeviceLogin)

	// Same browser again: known device, no alert, previous login shown.
	b.send(http.MethodPost, "/api/auth/logout", nil)
	b.refreshCSRF()
	b.login(c.customerID, testPassword, "")
	rec = b.secondFactor("code", e.nextCode(t, c.totpKey))
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out.NewDevice || out.PreviousLogin == nil || out.PreviousLogin.IP != strings.Split(b.ip, ":")[0] {
		t.Fatalf("known device = %d %s", rec.Code, rec.Body.String())
	}
	// /auth/me reports the same previous sign-in for the rest of the session.
	for range 2 {
		_, me = b.me()
		prev, _ := me["previous_login"].(map[string]any)
		if prev["at"] != out.PreviousLogin.At || prev["ip"] != out.PreviousLogin.IP {
			t.Fatalf("/auth/me previous_login = %v, want %+v", me["previous_login"], out.PreviousLogin)
		}
	}
	if n := e.count(t, c.email, mail.NewDeviceLogin); n != 1 {
		t.Fatalf("%d new-device emails after a known device, want 1", n)
	}

	// A new browser triggers the alert email.
	other := e.browser(t)
	other.login(c.customerID, testPassword, "")
	if rec := other.secondFactor("code", e.nextCode(t, c.totpKey)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"new_device":true`) {
		t.Fatalf("new browser = %d %s", rec.Code, rec.Body.String())
	}
	if n := e.count(t, c.email, mail.NewDeviceLogin); n != 2 {
		t.Fatalf("%d new-device emails, want 2", n)
	}
	// One session per user: the first browser is signed out.
	if status, _ := b.me(); status != http.StatusUnauthorized {
		t.Fatalf("first browser after a login elsewhere = %d, want 401", status)
	}
}

func TestAnotherUsersDeviceCookieIsNotTrusted(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	alice, bob := e.newCustomer(t, "active", true), e.newCustomer(t, "active", true)
	b := e.browser(t)
	b.login(alice.customerID, testPassword, "")
	b.secondFactor("code", e.nextCode(t, alice.totpKey))
	b.send(http.MethodPost, "/api/auth/logout", nil)
	b.refreshCSRF()

	b.login(bob.customerID, testPassword, "") // same browser, Alice's device cookie
	if rec := b.secondFactor("code", e.nextCode(t, bob.totpKey)); !strings.Contains(rec.Body.String(), `"new_device":true`) {
		t.Fatalf("Bob on Alice's device cookie = %s, want new_device", rec.Body.String())
	}
}

func TestRecoveryCodeSignsInOnce(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	b.login(c.customerID, testPassword, "")
	if rec := b.secondFactor("recovery_code", strings.ToUpper(c.recovery[0])); rec.Code != http.StatusOK {
		t.Fatalf("recovery code = %d %s", rec.Code, rec.Body.String())
	}
	b2 := e.browser(t)
	b2.login(c.customerID, testPassword, "")
	if rec := b2.secondFactor("recovery_code", c.recovery[0]); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("used recovery code = %d, want 422", rec.Code)
	}
	if rec := b2.send(http.MethodPost, "/api/auth/login/totp", map[string]string{"code": "123456", "recovery_code": c.recovery[1]}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("both code kinds at once = %d, want 422", rec.Code)
	}
}

func TestFrozenCustomersSignInClosedOnesCannot(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	frozen, closed := e.newCustomer(t, "frozen", true), e.newCustomer(t, "closed", true)
	b := e.browser(t)
	if rec := b.login(frozen.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("frozen = %d, want 200 (frozen users may sign in and view)", rec.Code)
	}
	if rec := e.browser(t).login(closed.customerID, testPassword, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("closed = %d, want the generic 401", rec.Code)
	}
}

// ---- Onboarding resumes by signing in ----

func TestOnboardingUserWithoutAuthenticatorResumesWithPassword(t *testing.T) {
	e := newEnv(t)
	c := e.newCustomer(t, "onboarding", false)
	b := e.browser(t)
	if rec := b.login(c.customerID, testPassword, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"next":"onboarding"`) {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	status, me := b.me()
	if status != http.StatusOK || me["auth_level"] != "onboarding" || me["onboarding_step"] != StepTOTPSetup {
		t.Fatalf("/auth/me = %d %v", status, me)
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusOK {
		t.Fatalf("resume at the authenticator step = %d", rec.Code)
	}
}

func TestOnboardingUserWithAuthenticatorReturnsToOnboarding(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "onboarding", true)
	b := e.browser(t)
	if rec := b.login(c.customerID, testPassword, ""); !strings.Contains(rec.Body.String(), `"next":"totp"`) {
		t.Fatalf("login = %s", rec.Body.String())
	}
	if rec := b.secondFactor("code", e.nextCode(t, c.totpKey)); rec.Code != http.StatusOK {
		t.Fatalf("second factor = %d %s", rec.Code, rec.Body.String())
	}
	status, me := b.me()
	if status != http.StatusOK || me["auth_level"] != "onboarding" || me["onboarding_step"] != StepPINSetup {
		t.Fatalf("/auth/me = %d %v, want onboarding at pin_setup", status, me)
	}
	if b.device() != nil || e.count(t, c.email, mail.NewDeviceLogin) != 0 {
		t.Fatal("an onboarding sign-in should not register a device")
	}
}

// ---- Re-enrolment after a staff authenticator reset ----

func TestReenrolmentAfterAuthenticatorReset(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	if _, err := e.pool.Exec(context.Background(), "DELETE FROM recovery_codes WHERE user_id = $1", c.id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(context.Background(), "DELETE FROM totp_credentials WHERE user_id = $1", c.id); err != nil {
		t.Fatal(err)
	}
	b := e.browser(t)
	rec := b.login(c.customerID, testPassword, "")
	var out struct {
		Next        string    `json:"next"`
		ChallengeID uuid.UUID `json:"challenge_id"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Next != NextTOTPEnroll || out.ChallengeID == uuid.Nil {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	if rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("enrolment before the email code = %d, want 401", rec.Code)
	}
	if rec := b.secondFactor("code", "123456"); rec.Code != http.StatusConflict {
		t.Fatalf("authenticator step during re-enrolment = %d, want 409", rec.Code)
	}
	mails := e.mailer.to(c.email)
	code := mails[len(mails)-1].data["Code"]
	if rec := b.send(http.MethodPost, "/api/auth/login/verify-email", map[string]string{"challenge_id": out.ChallengeID.String(), "otp": code}); rec.Code != http.StatusOK {
		t.Fatalf("verify email = %d %s", rec.Code, rec.Body.String())
	}
	_, key := b.startTOTP()
	rec = b.send(http.MethodPost, "/api/onboarding/totp/confirm", map[string]string{"code": e.nextCode(t, key)})
	var confirmed struct {
		RecoveryCodes []string `json:"recovery_codes"`
		SignIn        *struct {
			User struct {
				CustomerID string `json:"customer_id"`
			} `json:"user"`
			PreviousLogin *struct{ At, IP string } `json:"previous_login"`
			NewDevice     bool                     `json:"new_device"`
		} `json:"sign_in"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &confirmed) != nil || len(confirmed.RecoveryCodes) != 10 {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body.String())
	}
	// The confirm completed the sign-in, so it reports it like /auth/login/totp
	// (this customer's first sign-in: no previous one).
	if s := confirmed.SignIn; s == nil || s.User.CustomerID != c.customerID || !s.NewDevice || s.PreviousLogin != nil {
		t.Fatalf("sign_in = %+v, want the user, a new device and no previous sign-in", s)
	}
	b.refreshCSRF()
	if st, me := b.me(); st != http.StatusOK || me["auth_level"] != "full" {
		t.Fatalf("after re-enrolment /auth/me = %d %v, want a full session", st, me)
	}
	if b.device() == nil {
		t.Fatal("re-enrolment login set no device cookie")
	}
	e.waitForMail(t, c.email, mail.NewDeviceLogin)
}

// A re-enrolment left pending in a browser must not block a later normal
// sign-in there: by another user, or by the same user who re-enrolled elsewhere.
func TestPendingReenrolmentDoesNotBlockALaterSignIn(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	reset := func(c customer) {
		for _, q := range []string{"DELETE FROM recovery_codes WHERE user_id = $1", "DELETE FROM totp_credentials WHERE user_id = $1",
			"DELETE FROM otp_challenges WHERE user_id = $1"} { // codes: stands in for waiting out the 60 s between them
			if _, err := e.pool.Exec(context.Background(), q, c.id); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, other := e.newCustomer(t, "active", true), e.newCustomer(t, "active", true)
	reset(a)
	b := e.browser(t)
	if rec := b.login(a.customerID, testPassword, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), NextTOTPEnroll) {
		t.Fatalf("login = %d %s, want totp_enroll", rec.Code, rec.Body.String())
	}

	// Another user signs in in the same browser.
	if rec := b.login(other.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("other user's login = %d", rec.Code)
	}
	if rec := b.secondFactor("code", e.nextCode(t, other.totpKey)); rec.Code != http.StatusOK {
		t.Fatalf("other user's authenticator step = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// The same user: pending here, re-enrolled in another browser, then back here.
	reset(a)
	b = e.browser(t)
	b.login(a.customerID, testPassword, "")
	if _, err := e.pool.Exec(context.Background(), "DELETE FROM otp_challenges WHERE user_id = $1", a.id); err != nil {
		t.Fatal(err) // stands in for waiting out the 60 s between codes
	}
	elsewhere := e.browser(t)
	var out struct {
		ChallengeID uuid.UUID `json:"challenge_id"`
	}
	_ = json.Unmarshal(elsewhere.login(a.customerID, testPassword, "").Body.Bytes(), &out)
	mails := e.mailer.to(a.email)
	if rec := elsewhere.send(http.MethodPost, "/api/auth/login/verify-email",
		map[string]string{"challenge_id": out.ChallengeID.String(), "otp": mails[len(mails)-1].data["Code"]}); rec.Code != http.StatusOK {
		t.Fatalf("verify email elsewhere = %d", rec.Code)
	}
	_, key := elsewhere.startTOTP()
	if _, status := elsewhere.confirmTOTP(e.nextCode(t, key)); status != http.StatusOK {
		t.Fatalf("re-enrol elsewhere = %d", status)
	}
	if rec := b.login(a.customerID, testPassword, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"totp"`) {
		t.Fatalf("back in the first browser: login = %d %s, want next totp", rec.Code, rec.Body.String())
	}
	if rec := b.secondFactor("code", e.nextCode(t, key)); rec.Code != http.StatusOK {
		t.Fatalf("back in the first browser: authenticator step = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// An authenticator reset between the password and the code ends that sign-in
// (401, not a 500) without counting as a failure; the next sign-in re-enrols.
func TestAuthenticatorResetDuringSignIn(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	if rec := b.login(c.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("login = %d", rec.Code)
	}
	if _, err := e.pool.Exec(context.Background(), "DELETE FROM totp_credentials WHERE user_id = $1", c.id); err != nil {
		t.Fatal(err)
	}
	if rec := b.secondFactor("code", "123456"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code after the reset = %d %s, want 401", rec.Code, rec.Body.String())
	}
	var failures int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM login_events WHERE customer_id_attempted = $1 AND outcome <> 'success'", c.customerID).Scan(&failures); err != nil {
		t.Fatal(err)
	}
	if failures != 0 {
		t.Errorf("%d failures recorded, want none", failures)
	}
	if rec := e.browser(t).login(c.customerID, testPassword, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), NextTOTPEnroll) {
		t.Fatalf("next sign-in = %d %s, want totp_enroll", rec.Code, rec.Body.String())
	}
}

func TestNormalPre2FASessionCannotEnrolOrVerifyEmail(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	b := e.browser(t)
	b.login(c.customerID, testPassword, "")
	if rec := b.send(http.MethodPost, "/api/onboarding/totp/start", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("pre-2FA start = %d, want 401 (the secret must not be replaceable)", rec.Code)
	}
	if rec := b.send(http.MethodPost, "/api/auth/login/verify-email", map[string]string{"challenge_id": uuid.NewString(), "otp": "123456"}); rec.Code != http.StatusConflict {
		t.Fatalf("pre-2FA verify-email = %d, want 409", rec.Code)
	}
}

// ---- GET /auth/me during sign-up ----

func TestMeDuringSignUpRevealsNothingAboutExistingAccounts(t *testing.T) {
	e := newEnv(t)
	taken := newEmail()
	owner := e.browser(t)
	ch, _ := owner.register(form(taken))

	fresh := e.browser(t)
	fresh.register(form(newEmail()))
	phantom := e.browser(t)
	phantom.register(form(taken))

	_, a := fresh.me()
	_, p := phantom.me()
	delete(a, "idle_expires_at")
	delete(a, "absolute_expires_at")
	delete(p, "idle_expires_at")
	delete(p, "absolute_expires_at")
	if fmt.Sprint(a) != fmt.Sprint(p) {
		t.Fatalf("/auth/me differs:\nnew account: %v\nexisting:    %v", a, p)
	}
	if u := a["user"].(map[string]any); u["customer_id"] != nil || u["full_name"] != "Ravi Sharma" || a["onboarding_step"] != StepVerifyEmail {
		t.Fatalf("/auth/me before verification = %v", a)
	}

	owner.send(http.MethodPost, "/api/onboarding/email/verify", map[string]string{"challenge_id": ch.String(), "otp": e.codeFor(t, taken)})
	_, m := owner.me()
	if u := m["user"].(map[string]any); u["customer_id"] == nil || m["onboarding_step"] != StepTOTPSetup {
		t.Fatalf("/auth/me after verification = %v", m)
	}
}

func TestDeviceLabel(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36":                       "Chrome on macOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1": "Safari on iOS",
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36":                                "Chrome on Android",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0":                                                        "Firefox on Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0":                   "Edge on Windows",
		"curl/8.7.1": "Unknown browser",
	} {
		if got := deviceLabel(ua); got != want {
			t.Errorf("%q → %q, want %q", ua, got, want)
		}
	}
}
