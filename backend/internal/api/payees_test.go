package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"securebank/internal/accounts"
	"securebank/internal/payees"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

func (c *client) lookup(q string) (int, string, string) {
	c.t.Helper()
	rec := c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"`+q+`"}`)
	var out struct {
		DisplayNameMasked string `json:"display_name_masked"`
		LookupToken       string `json:"lookup_token"`
		Error             struct{ Code, Message string }
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 {
		return rec.Code, out.Error.Code + "|" + out.Error.Message, ""
	}
	return rec.Code, out.DisplayNameMasked, out.LookupToken
}

type added struct {
	PayeeID     string `json:"payee_id"`
	Status      string `json:"status"`
	ChallengeID string `json:"challenge_id"`
}

func (c *client) addPayee(token, nickname string) (int, added) {
	c.t.Helper()
	rec := c.json(http.MethodPost, "/api/payees", `{"lookup_token":"`+token+`","nickname":"`+nickname+`"}`)
	var out added
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (c *client) verifyPayee(payeeID, challengeID, code string) *httptest.ResponseRecorder {
	return c.json(http.MethodPost, "/api/payees/"+payeeID+"/verify", `{"challenge_id":"`+challengeID+`","otp":"`+code+`"}`)
}

// lastPayeeCode is the code in the newest add_payee email to the user.
func (a *testAPI) lastPayeeCode(t *testing.T, u user) (code, payee string) {
	t.Helper()
	m := a.mail.to(u.email)
	for i := len(m) - 1; i >= 0; i-- {
		if m[i].data["Payee"] != "" {
			return m[i].data["Code"], m[i].data["Payee"]
		}
	}
	t.Fatal("no payee email")
	return "", ""
}

func (a *testAPI) payer(t *testing.T) (*client, user, store.Account) {
	u, acct := a.activeCustomer(t)
	c := a.client(t)
	c.signIn(u)
	return c, u, acct
}

func TestLookupRevealsOnlyAMaskedName(t *testing.T) {
	a := newTestAPI(t)
	c, _, own := a.payer(t)
	_, target := a.activeCustomer(t)
	_, frozen := a.activeCustomer(t)
	if _, err := a.pool.Exec(context.Background(), "UPDATE accounts SET status = 'frozen' WHERE id = $1", frozen.ID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{target.Handle.String, target.AccountNumber, "  " + strings.ToUpper(target.Handle.String) + " "} {
		if code, masked, token := c.lookup(q); code != 200 || masked != "K**** Rao" || len(token) < 40 {
			t.Errorf("lookup %q = %d %q %q", q, code, masked, token)
		}
	}
	// Everything that can't be a payee looks exactly like an unknown account.
	unknown := accounts.NewNumber()
	_, want, _ := c.lookup(unknown)
	for name, q := range map[string]string{"own account": own.AccountNumber, "own handle": own.Handle.String, "treasury": "100000000008",
		"frozen account": frozen.AccountNumber, "unknown handle": "nobody0000@securebank"} {
		if code, got, _ := c.lookup(q); code != http.StatusNotFound || got != want {
			t.Errorf("%s = %d %q, want 404 %q", name, code, got, want)
		}
	}
	typo := target.AccountNumber[:11] + string('0'+(target.AccountNumber[11]-'0'+1)%10)
	for _, q := range []string{typo, "asha@securebank", "12345", "asha0427@gmail.com", "<script>"} {
		if code, _, _ := c.lookup(q); code != http.StatusUnprocessableEntity {
			t.Errorf("malformed %q = %d, want 422", q, code)
		}
	}
}

// The 11th lookup in an hour returns 429.
func TestEleventhLookupInAnHourIs429(t *testing.T) {
	a := newTestAPI(t)
	c, _, _ := a.payer(t)
	_, target := a.activeCustomer(t)
	for i := range 10 {
		q := accounts.NewNumber() // unknown ones count too
		if i%2 == 0 {
			q = target.Handle.String
		}
		if code, _, _ := c.lookup(q); code != 200 && code != 404 {
			t.Fatalf("lookup %d = %d", i+1, code)
		}
	}
	rec := c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"`+target.Handle.String+`"}`)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("11th lookup = %d (Retry-After %q), want 429", rec.Code, rec.Header().Get("Retry-After"))
	}
	other, _, _ := a.payer(t)
	if code, _, _ := other.lookup(target.Handle.String); code != 200 {
		t.Fatalf("another customer's first lookup = %d; the limit is per user", code)
	}
}

func TestAddConfirmListAndRemoveAPayee(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	c, u, _ := a.payer(t)
	_, target := a.activeCustomer(t)
	_, _, token := c.lookup(target.Handle.String)

	for _, nick := range []string{"", "Ravi-K", strings.Repeat("x", 31), "<b>"} {
		if code, _ := c.addPayee(token, nick); code != http.StatusUnprocessableEntity {
			t.Errorf("nickname %q = %d, want 422", nick, code)
		}
	}
	code, p := c.addPayee(token, "Kiran rent")
	if code != http.StatusCreated || p.Status != "pending_otp" || p.ChallengeID == "" {
		t.Fatalf("add = %d %+v", code, p)
	}
	if code, _ := c.addPayee(token, "Again"); code != http.StatusNotFound {
		t.Fatalf("reusing the lookup token = %d, want 404", code)
	}
	otpCode, named := a.lastPayeeCode(t, u)
	if named != "K**** Rao" {
		t.Fatalf("email names %q", named)
	}
	if rec := c.verifyPayee(p.PayeeID, p.ChallengeID, "000000"); rec.Code != http.StatusUnprocessableEntity && otpCode != "000000" {
		t.Fatalf("wrong code = %d, want 422", rec.Code)
	}
	before := time.Now()
	rec := c.verifyPayee(p.PayeeID, p.ChallengeID, otpCode)
	var v struct {
		Status   string    `json:"status"`
		ActiveAt time.Time `json:"active_at"`
	}
	decodeJSON(t, rec.Body.Bytes(), &v)
	if rec.Code != 200 || v.Status != "cooling" || v.ActiveAt.Before(before.Add(10*time.Minute-time.Second)) || v.ActiveAt.After(time.Now().Add(10*time.Minute+time.Second)) {
		t.Fatalf("verify = %d %s", rec.Code, rec.Body.String())
	}
	if a.audited(t, "payee_added", p.PayeeID) != 1 {
		t.Fatal("payee add not audited")
	}
	if rec := c.verifyPayee(p.PayeeID, p.ChallengeID, otpCode); rec.Code != http.StatusConflict {
		t.Fatalf("verifying again = %d, want 409", rec.Code)
	}
	_, _, token2 := c.lookup(target.AccountNumber)
	if code, _ := c.addPayee(token2, "Duplicate"); code != http.StatusConflict {
		t.Fatalf("adding the same account again = %d, want 409", code)
	}

	rec = c.do(http.MethodGet, "/api/payees", "", nil)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, `"nickname":"Kiran rent"`) || !strings.Contains(b, `"status":"cooling"`) ||
		!strings.Contains(b, `"masked_number":"`+accounts.Mask(target.AccountNumber)+`"`) || strings.Contains(b, target.AccountNumber) {
		t.Fatalf("list = %d %s", rec.Code, b)
	}

	// Another customer can't see, confirm or remove it.
	stranger, _, _ := a.payer(t)
	if rec := stranger.verifyPayee(p.PayeeID, p.ChallengeID, otpCode); rec.Code != http.StatusNotFound {
		t.Errorf("stranger verify = %d, want 404", rec.Code)
	}
	if rec := stranger.do(http.MethodDelete, "/api/payees/"+p.PayeeID, "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("stranger delete = %d, want 404", rec.Code)
	}
	if rec := stranger.do(http.MethodGet, "/api/payees", "", nil); rec.Body.String() != "[]\n" && rec.Body.String() != "[]" {
		t.Errorf("stranger list = %s", rec.Body.String())
	}

	if rec := c.do(http.MethodDelete, "/api/payees/"+p.PayeeID, "", nil); rec.Code != http.StatusNoContent || a.audited(t, "payee_removed", p.PayeeID) != 1 {
		t.Fatalf("delete = %d", rec.Code)
	}
	if rec := c.do(http.MethodDelete, "/api/payees/"+p.PayeeID, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete = %d, want 404", rec.Code)
	}
	var status string
	_ = a.pool.QueryRow(ctx, "SELECT status FROM payees WHERE id = $1", p.PayeeID).Scan(&status)
	if status != "removed" {
		t.Fatalf("row status %q: delete must be soft", status)
	}
	if rec := c.do(http.MethodGet, "/api/payees", "", nil); strings.Contains(rec.Body.String(), p.PayeeID) {
		t.Fatal("removed payee still listed")
	}
	// Age the earlier code past the 60 s OTP spacing instead of waiting.
	if _, err := a.pool.Exec(ctx, "UPDATE otp_challenges SET created_at = created_at - interval '61 seconds' WHERE user_id = $1", u.id); err != nil {
		t.Fatal(err)
	}
	_, _, token3 := c.lookup(target.Handle.String)
	if code, _ := c.addPayee(token3, "Back again"); code != http.StatusCreated {
		t.Fatalf("re-adding a removed payee = %d, want 201", code)
	}
}

// A payee whose code was refused (OTP spacing) or lost gets a new one without
// a new lookup; only its owner, only while it waits for a code.
func TestResendAPayeeCode(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	c, u, _ := a.payer(t)
	_, b := a.activeCustomer(t)
	_, other := a.activeCustomer(t)
	_, _, tb := c.lookup(b.Handle.String)
	_, pb := c.addPayee(tb, "Payee B")
	_, _, tc := c.lookup(other.Handle.String)
	if code, _ := c.addPayee(tc, "Payee C"); code != http.StatusTooManyRequests {
		t.Fatalf("second add within 60 s = %d, want 429", code)
	}
	var pc string
	_ = a.pool.QueryRow(ctx, "SELECT id FROM payees WHERE owner_user_id = $1 AND payee_account_id = $2", u.id, other.ID).Scan(&pc)
	resend := func(c *client, id string) (int, string) {
		rec := c.json(http.MethodPost, "/api/payees/"+id+"/resend", "")
		var out struct {
			ChallengeID string `json:"challenge_id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.ChallengeID
	}
	if code, _ := resend(c, pc); code != http.StatusTooManyRequests {
		t.Fatalf("resend within 60 s = %d, want 429", code)
	}
	if _, err := a.pool.Exec(ctx, "UPDATE otp_challenges SET created_at = created_at - interval '61 seconds' WHERE user_id = $1", u.id); err != nil {
		t.Fatal(err)
	}
	stranger, _, _ := a.payer(t)
	if code, _ := resend(stranger, pc); code != http.StatusNotFound {
		t.Fatalf("stranger resend = %d, want 404", code)
	}
	code, ch := resend(c, pc)
	if code != 200 || ch == "" {
		t.Fatalf("resend = %d", code)
	}
	otpCode, named := a.lastPayeeCode(t, u)
	if named != "K**** Rao" {
		t.Fatalf("email names %q", named)
	}
	if rec := c.verifyPayee(pc, ch, otpCode); rec.Code != 200 {
		t.Fatalf("verify with the resent code = %d %s", rec.Code, rec.Body.String())
	}
	if code, _ := resend(c, pc); code != http.StatusConflict {
		t.Fatalf("resend for a confirmed payee = %d, want 409", code)
	}
	if code, _ := resend(c, pb.PayeeID+"x"); code != http.StatusNotFound {
		t.Fatalf("malformed id = %d", code)
	}
}

// Another payee's OTP fails.
func TestAnotherPayeesCodeFails(t *testing.T) {
	a := newTestAPI(t)
	c, u, _ := a.payer(t)
	_, b := a.activeCustomer(t)
	_, other := a.activeCustomer(t)
	_, _, tb := c.lookup(b.Handle.String)
	_, pb := c.addPayee(tb, "Payee B")
	codeB, _ := a.lastPayeeCode(t, u)
	_, _, tc := c.lookup(other.Handle.String)
	// The second code is refused for 60 s (OTP spacing), but the payee row exists.
	if code, _ := c.addPayee(tc, "Payee C"); code != http.StatusTooManyRequests {
		t.Fatalf("second add within 60 s = %d, want 429", code)
	}
	var pc string
	_ = a.pool.QueryRow(context.Background(), "SELECT id FROM payees WHERE owner_user_id = $1 AND payee_account_id = $2", u.id, other.ID).Scan(&pc)

	if rec := c.verifyPayee(pc, pb.ChallengeID, codeB); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("payee B's code on payee C = %d, want 422", rec.Code)
	}
	var status string
	_ = a.pool.QueryRow(context.Background(), "SELECT status FROM payees WHERE id = $1", pc).Scan(&status)
	if status != "pending_otp" {
		t.Fatalf("payee C is %s", status)
	}
	if rec := c.verifyPayee(pb.PayeeID, pb.ChallengeID, codeB); rec.Code != 200 {
		t.Fatalf("payee B's own code = %d, want 200", rec.Code)
	}
}

func TestLookupTokensAreSingleUseAndPersonal(t *testing.T) {
	a := newTestAPI(t)
	c, _, _ := a.payer(t)
	_, target := a.activeCustomer(t)
	_, _, token := c.lookup(target.Handle.String)
	thief, _, _ := a.payer(t)
	if code, _ := thief.addPayee(token, "Stolen"); code != http.StatusNotFound {
		t.Fatalf("another customer's token = %d, want 404", code)
	}
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc := *c
			code, _ := cc.addPayee(token, "Race")
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[201] != 1 || codes[404] != 3 {
		t.Fatalf("simultaneous redemptions: %v, want one 201", codes)
	}
	_, _, expired := c.lookup(target.AccountNumber)
	if _, err := a.pool.Exec(context.Background(), "UPDATE payee_lookups SET expires_at = now() - interval '1 second' WHERE expires_at > now()"); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.addPayee(expired, "Late"); code != http.StatusNotFound {
		t.Fatalf("expired token = %d, want 404", code)
	}
}

// A transfer to a cooling payee is refused. This checks payees.ForTransfer,
// the gate a transfer's create and confirm both call.
func TestCoolingPayeeCannotBePaid(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	c, u, _ := a.payer(t)
	_, target := a.activeCustomer(t)
	_, _, token := c.lookup(target.Handle.String)
	_, p := c.addPayee(token, "Kiran")
	payeeID := uuid.MustParse(p.PayeeID)

	now := time.Now()
	svc := payees.New(payees.Deps{Pool: a.pool, AuditKey: testdb.AuditKey, Now: func() time.Time { return now }})
	q := store.New(a.pool)
	if _, err := svc.ForTransfer(ctx, q, u.id, payeeID); !errors.Is(err, payees.ErrNotConfirmed) {
		t.Fatalf("unconfirmed payee: %v", err)
	}
	code, _ := a.lastPayeeCode(t, u)
	if rec := c.verifyPayee(p.PayeeID, p.ChallengeID, code); rec.Code != 200 {
		t.Fatalf("verify = %d", rec.Code)
	}
	for _, at := range []time.Duration{0, 9*time.Minute + 59*time.Second} {
		now = time.Now().Add(at)
		_, err := svc.ForTransfer(ctx, q, u.id, payeeID)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusConflict || !strings.Contains(he.Message, "10 minutes") {
			t.Fatalf("cooling payee at +%v: %v, want 409", at, err)
		}
	}
	now = time.Now().Add(10*time.Minute + time.Second)
	if acct, err := svc.ForTransfer(ctx, q, u.id, payeeID); err != nil || acct != target.ID {
		t.Fatalf("after cooling: %v %v", acct, err)
	}
	stranger := a.newUser(t, "customer", "active", true)
	if _, err := svc.ForTransfer(ctx, q, stranger.id, payeeID); !errors.Is(err, httpx.ErrNotFound) {
		t.Fatalf("someone else's payee: %v", err)
	}
	if rec := c.do(http.MethodDelete, "/api/payees/"+p.PayeeID, "", nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if _, err := svc.ForTransfer(ctx, q, u.id, payeeID); !errors.Is(err, httpx.ErrNotFound) {
		t.Fatalf("removed payee: %v", err)
	}
}

func TestPayeesAreForCustomersOnly(t *testing.T) {
	a := newTestAPI(t)
	staff, _ := a.staffClient(t, "manager")
	for _, r := range []struct{ method, path string }{{"POST", "/api/payees/lookup"}, {"POST", "/api/payees"}, {"GET", "/api/payees"},
		{"POST", "/api/payees/" + uuid.NewString() + "/verify"}, {"DELETE", "/api/payees/" + uuid.NewString()}} {
		if rec := staff.json(r.method, r.path, "{}"); rec.Code != http.StatusForbidden {
			t.Errorf("staff %s %s = %d, want 403", r.method, r.path, rec.Code)
		}
	}
}
