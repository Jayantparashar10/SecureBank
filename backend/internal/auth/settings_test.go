package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"securebank/internal/mail"
	"securebank/internal/platform/crypto"
	"securebank/internal/store"
)

// signedIn returns a browser with a full session for a new active customer.
func (e *env) signedIn(t *testing.T, role string) (*browser, customer) {
	t.Helper()
	c := e.newCustomer(t, "active", true)
	if role != "customer" {
		if _, err := e.pool.Exec(context.Background(), "UPDATE users SET role = $2 WHERE id = $1", c.id, role); err != nil {
			t.Fatal(err)
		}
	}
	b := e.browser(t)
	if rec := b.login(c.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("login = %d", rec.Code)
	}
	if rec := b.secondFactor("code", e.nextCode(t, c.totpKey)); rec.Code != http.StatusOK {
		t.Fatalf("second factor = %d %s", rec.Code, rec.Body.String())
	}
	return b, c
}

// lastCode is the newest emailed code to addr.
func (e *env) lastCode(t *testing.T, addr string) string {
	t.Helper()
	mails := e.mailer.to(addr)
	for i := len(mails) - 1; i >= 0; i-- {
		if c := mails[i].data["Code"]; c != "" {
			return c
		}
	}
	t.Fatalf("no code emailed to %s", addr)
	return ""
}

func challengeOf(t *testing.T, rec interface{ Result() *http.Response }, body []byte) uuid.UUID {
	t.Helper()
	var out struct {
		ChallengeID uuid.UUID `json:"challenge_id"`
	}
	_ = json.Unmarshal(body, &out)
	return out.ChallengeID
}

func (b *browser) settingsOTP(purpose string) uuid.UUID {
	b.t.Helper()
	rec := b.send(http.MethodPost, "/api/me/otp", map[string]string{"purpose": purpose})
	if rec.Code != http.StatusAccepted {
		b.t.Fatalf("/me/otp %s = %d %s", purpose, rec.Code, rec.Body.String())
	}
	return challengeOf(b.t, rec, rec.Body.Bytes())
}

// audited reports how many audit entries record action for the user.
func (e *env) audited(t *testing.T, userID uuid.UUID, action string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE target_id = $1 AND action = $2 AND actor_user_id = $3",
		userID.String(), action, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// expectAuditedAndAlerted checks that a change wrote one audit entry and sent its alert email.
func (e *env) expectAuditedAndAlerted(t *testing.T, c customer, action string, to string, tmpl mail.Template) {
	t.Helper()
	if n := e.audited(t, c.id, action); n != 1 {
		t.Errorf("%s: %d audit entries, want 1", action, n)
	}
	if e.count(t, to, tmpl) == 0 {
		t.Errorf("%s: no %s email to %s", action, tmpl, to)
	}
}

// addOtherSession records a second tracked session for the user, as if it
// had signed in elsewhere a moment earlier.
func (e *env) addOtherSession(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	token := "other-" + crypto.RandomDigits(12)
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, "INSERT INTO sessions (token, data, expiry) VALUES ($1, '\\x00', now() + interval '5 minutes')", token); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, "INSERT INTO user_sessions (user_id, token, ip) VALUES ($1, $2, '192.0.2.1')", userID, token); err != nil {
		t.Fatal(err)
	}
	return token
}

func (e *env) sessionExists(t *testing.T, token string) bool {
	var n int
	_ = e.pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE token = $1", token).Scan(&n)
	return n > 0
}

// ---- Change password ----

func TestChangePasswordEndsEveryOtherSession(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	other := e.addOtherSession(t, c.id)
	ch := b.settingsOTP("change_password")
	const newPW = "an even longer brand new passphrase 9"

	send := func(current, totpCode, code string) int {
		return b.send(http.MethodPost, "/api/me/password", map[string]string{"current_password": current, "totp_code": totpCode,
			"challenge_id": ch.String(), "otp": code, "new_password": newPW}).Code
	}
	if got := send("not my password", e.nextCode(t, c.totpKey), e.lastCode(t, c.email)); got != http.StatusUnprocessableEntity {
		t.Fatalf("wrong current password = %d, want 422", got)
	}
	if got := send(testPassword, "000000", e.lastCode(t, c.email)); got != http.StatusUnprocessableEntity {
		t.Fatalf("wrong authenticator code = %d, want 422", got)
	}
	if got := send(testPassword, e.nextCode(t, c.totpKey), e.lastCode(t, c.email)); got != http.StatusNoContent {
		t.Fatalf("change = %d, want 204", got)
	}
	// After a password change no other session survives.
	if e.sessionExists(t, other) {
		t.Fatal("another session survived the password change")
	}
	if status, _ := b.me(); status != http.StatusOK {
		t.Fatalf("the session that made the change = %d, want it kept", status)
	}
	e.expectAuditedAndAlerted(t, c, "password_changed", c.email, mail.SecurityAlert)
	if rec := e.browser(t).login(c.customerID, testPassword, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old password = %d, want 401", rec.Code)
	}
	if rec := e.browser(t).login(c.customerID, newPW, ""); rec.Code != http.StatusOK {
		t.Fatalf("new password = %d, want 200", rec.Code)
	}
}

func TestNewPasswordPolicyOnChange(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	for name, pw := range map[string]string{"short": "short", "breached": "Password123!", "has customer ID": "x" + c.customerID + "-long-enough"} {
		rec := b.send(http.MethodPost, "/api/me/password", map[string]string{"current_password": testPassword, "totp_code": "123456",
			"challenge_id": uuid.NewString(), "otp": "123456", "new_password": pw})
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "new_password") {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

// Wrong step-up codes belong to the user who made them: another user signing
// in in the same browser starts with none.
func TestStepUpFailuresDontCarryOverToAnotherUser(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, _ := e.signedIn(t, "customer")
	for range 4 {
		b.send(http.MethodPost, "/api/me/recovery-codes", map[string]string{"totp_code": "000000"})
	}
	other := e.newCustomer(t, "active", true)
	if rec := b.login(other.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("other user's login = %d", rec.Code)
	}
	if rec := b.secondFactor("code", e.nextCode(t, other.totpKey)); rec.Code != http.StatusOK {
		t.Fatalf("other user's second factor = %d", rec.Code)
	}
	if rec := b.send(http.MethodPost, "/api/me/recovery-codes", map[string]string{"totp_code": "000000"}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("the other user's first wrong step-up code = %d, want 422 (not the previous user's 5th)", rec.Code)
	}
}

func TestFiveWrongStepUpCodesEndTheSession(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, _ := e.signedIn(t, "customer")
	for i := 1; i <= 4; i++ {
		if rec := b.send(http.MethodPost, "/api/me/recovery-codes", map[string]string{"totp_code": "000000"}); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("wrong code %d = %d, want 422", i, rec.Code)
		}
	}
	if rec := b.send(http.MethodPost, "/api/me/recovery-codes", map[string]string{"totp_code": "000000"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("5th wrong code = %d, want 401", rec.Code)
	}
	b.refreshCSRF()
	if status, _ := b.me(); status != http.StatusUnauthorized {
		t.Fatalf("session after 5 wrong codes = %d, want ended", status)
	}
}

// ---- Forgot and reset password ----

func (b *browser) forgot(customerID string) (int, uuid.UUID) {
	rec := b.send(http.MethodPost, "/api/auth/password/forgot", map[string]string{"customer_id": customerID, "captcha_token": "t"})
	return rec.Code, challengeOf(b.t, rec, rec.Body.Bytes())
}

func (b *browser) reset(ch uuid.UUID, code, pw string) int {
	return b.send(http.MethodPost, "/api/auth/password/reset", map[string]string{"challenge_id": ch.String(), "otp": code, "new_password": pw}).Code
}

func TestForgotPasswordLooksTheSameForUnknownIDs(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	c := e.newCustomer(t, "active", true)
	unknown := unknownID(t, e)
	rb, ub := e.browser(t), e.browser(t)

	for i := 1; i <= 3; i++ {
		rs, _ := rb.forgot(c.customerID)
		us, _ := ub.forgot(unknown)
		if rs != http.StatusAccepted || us != rs {
			t.Fatalf("forgot %d: real %d, unknown %d; want 202 for both (a repeat within 60 s too)", i, rs, us)
		}
	}
	rs, _ := rb.forgot(c.customerID)
	us, _ := ub.forgot(unknown)
	if rs != http.StatusTooManyRequests || us != rs {
		t.Fatalf("4th forgot in an hour: real %d, unknown %d; want 429 for both", rs, us)
	}

	// Wrong codes: 422, 422, then 423 for both.
	rb2, ub2 := e.browser(t), e.browser(t)
	_, _ = e.pool.Exec(context.Background(), "DELETE FROM rate_limits WHERE key LIKE 'forgot%'")
	_, rch := rb2.forgot(c.customerID)
	_, uch := ub2.forgot(unknown)
	for i, want := range []int{422, 422, 423, 423} {
		r := rb2.reset(rch, "000000", "a brand new long passphrase 5")
		u := ub2.reset(uch, "000000", "a brand new long passphrase 5")
		if r != want || u != want {
			t.Fatalf("reset attempt %d: real %d, unknown %d; want %d", i+1, r, u, want)
		}
	}
}

func TestResetPasswordEndsEverySession(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	signedIn, c := e.signedIn(t, "customer")
	b := e.browser(t)
	_, ch := b.forgot(c.customerID)
	code := e.lastCode(t, c.email)

	if got := e.browser(t).reset(ch, code, "a brand new long passphrase 5"); got != http.StatusUnprocessableEntity {
		t.Fatalf("reset from a different browser = %d, want 422", got)
	}
	if got := b.reset(ch, code, "a brand new long passphrase 5"); got != http.StatusNoContent {
		t.Fatalf("reset = %d, want 204", got)
	}
	if status, _ := signedIn.me(); status != http.StatusUnauthorized {
		t.Fatalf("signed-in browser after a reset = %d, want 401", status)
	}
	e.expectAuditedAndAlerted(t, c, "password_reset", c.email, mail.SecurityAlert)
	if rec := e.browser(t).login(c.customerID, "a brand new long passphrase 5", ""); !strings.Contains(rec.Body.String(), `"next":"totp"`) {
		t.Fatalf("login after reset = %s; the authenticator must still be required", rec.Body.String())
	}
	if got := b.reset(ch, code, "another brand new passphrase 6"); got != http.StatusUnprocessableEntity {
		t.Fatalf("reusing the reset code = %d, want 422", got)
	}
}

// ---- Roles ----

func TestStaffMayOnlyRequestThePasswordCode(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, _ := e.signedIn(t, "support")
	if rec := b.send(http.MethodPost, "/api/me/otp", map[string]string{"purpose": "change_password"}); rec.Code != http.StatusAccepted {
		t.Fatalf("staff change_password code = %d, want 202", rec.Code)
	}
	for _, p := range []string{"change_pin", "pin_reset"} {
		if rec := b.send(http.MethodPost, "/api/me/otp", map[string]string{"purpose": p}); rec.Code != http.StatusForbidden {
			t.Errorf("staff %s code = %d, want 403", p, rec.Code)
		}
	}
	for _, path := range []string{"/api/me/pin", "/api/me/email/start", "/api/me/freeze"} {
		if rec := b.send(http.MethodPost, path, map[string]string{}); rec.Code != http.StatusForbidden {
			t.Errorf("staff %s = %d, want 403", path, rec.Code)
		}
	}
}

// ---- PIN ----

func TestChangeAndResetPIN(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	ctx := context.Background()
	if err := e.pins.Set(ctx, c.id, "135790"); err != nil {
		t.Fatal(err)
	}
	pinReq := func(ch uuid.UUID, code, newPIN string) int {
		return b.send(http.MethodPost, "/api/me/pin", map[string]string{"totp_code": e.nextCode(t, c.totpKey),
			"challenge_id": ch.String(), "otp": code, "new_pin": newPIN}).Code
	}
	ch := b.settingsOTP("change_pin")
	if got := pinReq(ch, e.lastCode(t, c.email), "123456"); got != http.StatusUnprocessableEntity {
		t.Fatalf("weak new PIN = %d, want 422", got)
	}
	if got := pinReq(ch, e.lastCode(t, c.email), "246813"); got != http.StatusNoContent {
		t.Fatalf("change PIN = %d, want 204", got)
	}
	if err := e.pins.Verify(ctx, c.id, "246813"); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
	e.expectAuditedAndAlerted(t, c, "pin_changed", c.email, mail.SecurityAlert)

	// Lock it, then reset. The client can't tell it's locked: asking for a
	// change_pin code gets a pin_reset code, which resets it.
	for range 3 {
		_ = e.pins.Verify(ctx, c.id, "000000")
	}
	_, _ = e.pool.Exec(ctx, "UPDATE otp_challenges SET created_at = created_at - interval '61 seconds' WHERE user_id = $1", c.id)
	ch = b.settingsOTP("change_pin")
	if got := pinReq(ch, e.lastCode(t, c.email), "924613"); got != http.StatusNoContent {
		t.Fatalf("reset a locked PIN with the code asked for as change_pin = %d, want 204", got)
	}
	if err := e.pins.Verify(ctx, c.id, "924613"); err != nil {
		t.Fatalf("PIN after reset should be unlocked: %v", err)
	}
	if e.audited(t, c.id, "pin_reset") != 1 {
		t.Fatal("PIN reset not audited")
	}

	// And the other way round: a pin_reset request on an unlocked PIN changes it.
	_, _ = e.pool.Exec(ctx, "UPDATE otp_challenges SET created_at = created_at - interval '61 seconds' WHERE user_id = $1", c.id)
	ch = b.settingsOTP("pin_reset")
	if got := pinReq(ch, e.lastCode(t, c.email), "246813"); got != http.StatusNoContent {
		t.Fatalf("change an unlocked PIN with the code asked for as pin_reset = %d, want 204", got)
	}
	if e.audited(t, c.id, "pin_changed") != 2 {
		t.Fatal("second PIN change not audited as pin_changed")
	}
}

// ---- Email ----

func TestChangeEmail(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	newAddr := newEmail()
	if rec := b.send(http.MethodPost, "/api/me/email/start", map[string]string{"new_email": strings.ToUpper(c.email), "totp_code": e.nextCode(t, c.totpKey)}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("same address = %d, want 422", rec.Code)
	}
	rec := b.send(http.MethodPost, "/api/me/email/start", map[string]string{"new_email": newAddr, "totp_code": e.nextCode(t, c.totpKey)})
	var ch struct {
		Old uuid.UUID `json:"old_challenge_id"`
		New uuid.UUID `json:"new_challenge_id"`
	}
	if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &ch) != nil {
		t.Fatalf("start = %d %s", rec.Code, rec.Body.String())
	}
	oldCode, newCode := e.lastCode(t, c.email), e.lastCode(t, newAddr)
	confirm := func(o, n string) int {
		return b.send(http.MethodPost, "/api/me/email/confirm", map[string]string{"old_challenge_id": ch.Old.String(), "old_otp": o,
			"new_challenge_id": ch.New.String(), "new_otp": n}).Code
	}
	if got := confirm(newCode, oldCode); got != http.StatusUnprocessableEntity {
		t.Fatalf("codes swapped = %d, want 422", got)
	}
	if got := confirm(oldCode, newCode); got != http.StatusNoContent {
		t.Fatalf("confirm = %d, want 204", got)
	}
	var stored string
	_ = e.pool.QueryRow(context.Background(), "SELECT email FROM users WHERE id = $1", c.id).Scan(&stored)
	if stored != newAddr {
		t.Fatalf("email = %q, want %q", stored, newAddr)
	}
	e.expectAuditedAndAlerted(t, c, "email_changed", c.email, mail.EmailChanged) // the alert goes to the OLD address
}

func TestChangeEmailToATakenAddressFailsOnlyAtConfirm(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	other := e.newCustomer(t, "active", false)
	rec := b.send(http.MethodPost, "/api/me/email/start", map[string]string{"new_email": other.email, "totp_code": e.nextCode(t, c.totpKey)})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start with a taken address = %d, want 202 (no probing)", rec.Code)
	}
	var ch struct {
		Old uuid.UUID `json:"old_challenge_id"`
		New uuid.UUID `json:"new_challenge_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ch)
	got := b.send(http.MethodPost, "/api/me/email/confirm", map[string]string{"old_challenge_id": ch.Old.String(), "old_otp": e.lastCode(t, c.email),
		"new_challenge_id": ch.New.String(), "new_otp": e.lastCode(t, other.email)}).Code
	if got != http.StatusConflict {
		t.Fatalf("confirm with a taken address = %d, want 409", got)
	}
}

// ---- Recovery codes ----

func TestRegenerateRecoveryCodes(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	rec := b.send(http.MethodPost, "/api/me/recovery-codes", map[string]string{"totp_code": e.nextCode(t, c.totpKey)})
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.RecoveryCodes) != 10 {
		t.Fatalf("regenerate = %d %s", rec.Code, rec.Body.String())
	}
	ctx := context.Background()
	if err := e.authn.UseRecoveryCode(ctx, c.id, c.recovery[0]); err == nil {
		t.Fatal("an old recovery code still works")
	}
	if err := e.authn.UseRecoveryCode(ctx, c.id, out.RecoveryCodes[0]); err != nil {
		t.Fatalf("new recovery code: %v", err)
	}
	e.expectAuditedAndAlerted(t, c, "recovery_codes_regenerated", c.email, mail.SecurityAlert)
}

// ---- Sessions, devices and history ----

func TestSessionsListAndRevoke(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	other := e.addOtherSession(t, c.id)
	rec := b.send(http.MethodGet, "/api/me/sessions", nil)
	var list []struct {
		ID      uuid.UUID `json:"id"`
		Current bool      `json:"current"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 2 {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	var otherID, currentID uuid.UUID
	for _, s := range list {
		if s.Current {
			currentID = s.ID
		} else {
			otherID = s.ID
		}
	}
	if currentID == uuid.Nil || otherID == uuid.Nil {
		t.Fatalf("current flag wrong: %s", rec.Body.String())
	}

	// Another user's session ID is a 404, like a missing one.
	_, stranger := e.signedIn(t, "customer")
	strangerOther := e.addOtherSession(t, stranger.id)
	var strangerID uuid.UUID
	_ = e.pool.QueryRow(context.Background(), "SELECT id FROM user_sessions WHERE token = $1", strangerOther).Scan(&strangerID)
	if rec := b.send(http.MethodDelete, "/api/me/sessions/"+strangerID.String(), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke another user's session = %d, want 404", rec.Code)
	}
	if rec := b.send(http.MethodDelete, "/api/me/sessions/not-a-uuid", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke a malformed ID = %d, want 404", rec.Code)
	}

	if rec := b.send(http.MethodDelete, "/api/me/sessions/"+otherID.String(), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if e.sessionExists(t, other) {
		t.Fatal("revoked session still exists")
	}
	e.expectAuditedAndAlerted(t, c, "session_revoked", c.email, mail.SecurityAlert)

	if rec := b.send(http.MethodDelete, "/api/me/sessions/"+currentID.String(), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke current = %d", rec.Code)
	}
	b.refreshCSRF()
	if status, _ := b.me(); status != http.StatusUnauthorized {
		t.Fatalf("after revoking the current session = %d, want 401", status)
	}
}

func TestDevicesListAndRevoke(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	rec := b.send(http.MethodGet, "/api/me/devices", nil)
	var list []struct {
		ID    uuid.UUID `json:"id"`
		Label string    `json:"label"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 1 {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	_, stranger := e.signedIn(t, "customer")
	var strangerDevice uuid.UUID
	_ = e.pool.QueryRow(context.Background(), "SELECT id FROM devices WHERE user_id = $1", stranger.id).Scan(&strangerDevice)
	if rec := b.send(http.MethodDelete, "/api/me/devices/"+strangerDevice.String(), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke another user's device = %d, want 404", rec.Code)
	}
	if rec := b.send(http.MethodDelete, "/api/me/devices/"+list[0].ID.String(), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", rec.Code)
	}
	e.expectAuditedAndAlerted(t, c, "device_revoked", c.email, mail.SecurityAlert)

	// The browser still holds the cookie, but the device is forgotten: the next sign-in is "new".
	b.send(http.MethodPost, "/api/auth/logout", nil)
	b.refreshCSRF()
	b.login(c.customerID, testPassword, "")
	if rec := b.secondFactor("code", e.nextCode(t, c.totpKey)); !strings.Contains(rec.Body.String(), `"new_device":true`) {
		t.Fatalf("sign-in on a revoked device = %s, want new_device", rec.Body.String())
	}
}

func TestLoginHistoryPages(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	for range 4 {
		e.browser(t).login(c.customerID, "wrong", "token")
	}
	cursor, pages, rows := "", 0, 0
	for {
		rec := b.send(http.MethodGet, "/api/me/login-history?limit=2&cursor="+cursor, nil)
		var out struct {
			Items []struct {
				At, Outcome string
			} `json:"items"`
			NextCursor *string `json:"next_cursor"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("history = %d %s", rec.Code, rec.Body.String())
		}
		pages++
		rows += len(out.Items)
		if out.NextCursor == nil {
			break
		}
		cursor = *out.NextCursor
	}
	// 4 wrong passwords + 1 success = 5 rows: pages of 2, 2, 1.
	if pages != 3 || rows != 5 {
		t.Fatalf("%d rows on %d pages, want 5 on 3", rows, pages)
	}
	if rec := b.send(http.MethodGet, "/api/me/login-history?cursor=garbage", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad cursor = %d, want 422", rec.Code)
	}
	if rec := b.send(http.MethodGet, "/api/me/login-history?limit=51", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("limit 51 = %d, want 422", rec.Code)
	}
}

// ---- Self-freeze ----

func TestSelfFreeze(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	ctx := context.Background()
	acct, err := store.New(e.pool).CreateAccount(ctx, store.CreateAccountParams{UserID: uuid.NullUUID{UUID: c.id, Valid: true},
		AccountNumber: crypto.RandomDigits(12), Handle: pgtype.Text{String: "h" + crypto.RandomDigits(10), Valid: true}, Type: "savings"})
	if err != nil {
		t.Fatal(err)
	}
	if rec := b.send(http.MethodPost, "/api/me/freeze", map[string]string{"totp_code": e.nextCode(t, c.totpKey)}); rec.Code != http.StatusNoContent {
		t.Fatalf("freeze = %d %s", rec.Code, rec.Body.String())
	}
	var userStatus, acctStatus string
	_ = e.pool.QueryRow(ctx, "SELECT u.status, a.status FROM users u JOIN accounts a ON a.user_id = u.id WHERE a.id = $1", acct.ID).Scan(&userStatus, &acctStatus)
	if userStatus != "frozen" || acctStatus != "frozen" {
		t.Fatalf("user %q, account %q; want both frozen", userStatus, acctStatus)
	}
	b.refreshCSRF()
	if status, _ := b.me(); status != http.StatusUnauthorized {
		t.Fatalf("session after freezing = %d, want ended", status)
	}
	e.expectAuditedAndAlerted(t, c, "self_freeze", c.email, mail.SecurityAlert)
	if rec := e.browser(t).login(c.customerID, testPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("frozen customer signing in = %d, want 200 (view only)", rec.Code)
	}
}

func TestChangeEmailNeedsTheNewAddressCode(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	b, c := e.signedIn(t, "customer")
	newAddr := newEmail()
	rec := b.send(http.MethodPost, "/api/me/email/start", map[string]string{"new_email": newAddr, "totp_code": e.nextCode(t, c.totpKey)})
	var ch struct {
		Old uuid.UUID `json:"old_challenge_id"`
		New uuid.UUID `json:"new_challenge_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ch)
	wrong := "000000"
	if e.lastCode(t, newAddr) == wrong {
		wrong = "000001"
	}
	got := b.send(http.MethodPost, "/api/me/email/confirm", map[string]string{"old_challenge_id": ch.Old.String(), "old_otp": e.lastCode(t, c.email),
		"new_challenge_id": ch.New.String(), "new_otp": wrong}).Code
	var stored string
	_ = e.pool.QueryRow(context.Background(), "SELECT email FROM users WHERE id = $1", c.id).Scan(&stored)
	if got != http.StatusUnprocessableEntity || stored != c.email {
		t.Fatalf("right old code, wrong new code = %d, email now %q; want 422 and unchanged", got, stored)
	}
}

// While email is failing, sign-up and forgot password still answer as for an
// unknown account (202), so a mail outage reveals nothing and a new account
// isn't stranded: its code is stored and the user resends it later.
func TestMailOutageLooksLikeEverythingElse(t *testing.T) {
	e := newEnv(t)
	e.useClock()
	email := newEmail()
	e.mailer.failTo = email
	id, rec := e.browser(t).register(form(email))
	if rec.Code != http.StatusAccepted || id == uuid.Nil {
		t.Fatalf("sign-up while its email fails = %d %s, want 202 with a challenge", rec.Code, rec.Body.String())
	}

	c := e.newCustomer(t, "active", true)
	e.mailer.failTo = c.email
	if status, ch := e.browser(t).forgot(c.customerID); status != http.StatusAccepted || ch == uuid.Nil {
		t.Fatalf("forgot while its email fails = %d, want 202 like an unknown ID", status)
	}
}
