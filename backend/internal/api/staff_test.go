package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"securebank/internal/accounts"
	"securebank/internal/mail"
	"securebank/internal/platform/db"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

// stepUpCode gives a code the replay guard accepts again. Sign-in already
// used the current 30 s step, and the harness runs on real time.
func (a *testAPI) stepUpCode(t *testing.T, u user) string {
	t.Helper()
	if _, err := a.pool.Exec(context.Background(), "UPDATE totp_credentials SET last_used_step = 0 WHERE user_id = $1", u.id); err != nil {
		t.Fatal(err)
	}
	return totpAt(t, u.totpKey, time.Now())
}

func (a *testAPI) staffClient(t *testing.T, role string) (*client, user) {
	u := a.newUser(t, role, "active", false)
	c := a.client(t)
	c.signIn(u)
	return c, u
}

// activeCustomer is a customer whose KYC was approved: savings account with the welcome credit.
func (a *testAPI) activeCustomer(t *testing.T) (user, store.Account) {
	t.Helper()
	u := a.newUser(t, "customer", "active", true)
	approver := a.newUser(t, "manager", "active", false)
	var acct store.Account
	err := db.WithTx(context.Background(), a.pool, func(q *store.Queries) (err error) {
		acct, err = accounts.New(testdb.AuditKey).Open(context.Background(), q,
			accounts.Opening{UserID: u.id, FullName: "Kiran Rao", ApprovedBy: approver.id, ApproverRole: "manager"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return u, acct
}

func decodeJSON(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("response %s: %v", raw, err)
	}
}

func (a *testAPI) audited(t *testing.T, action, targetID string) int {
	var n int
	_ = a.pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE action = $1 AND target_id = $2", action, targetID).Scan(&n)
	return n
}

func (a *testAPI) uploadedKYC(t *testing.T) (*client, user, uuid.UUID) {
	c, u := a.atKYCStep(t)
	if got := c.upload("id.pdf", []byte(samplePDF)); got != http.StatusAccepted {
		t.Fatalf("upload = %d", got)
	}
	var id uuid.UUID
	_ = a.pool.QueryRow(context.Background(), "SELECT id FROM kyc_documents WHERE user_id = $1", u.id).Scan(&id)
	return c, u, id
}

func TestKYCApprovalOpensTheAccount(t *testing.T) {
	a := newTestAPI(t)
	cust, u, doc := a.uploadedKYC(t)
	support, supportUser := a.staffClient(t, "support")

	rec := support.do(http.MethodGet, "/api/staff/kyc/"+doc.String(), "", nil)
	var detail struct {
		Customer struct{ CustomerID, FullName, EmailMasked, MobileMasked string } `json:"customer"`
		SHA256   string                                                           `json:"sha256"`
		Status   string                                                           `json:"status"`
	}
	raw := rec.Body.Bytes()
	decodeJSON(t, raw, &detail)
	sum := sha256.Sum256([]byte(samplePDF))
	if rec.Code != 200 || detail.SHA256 != hex.EncodeToString(sum[:]) || detail.Status != "pending" ||
		!strings.Contains(string(raw), `"email_masked":"a***@example.test"`) || !strings.Contains(string(raw), `"mobile_masked":"XXXXXX3210"`) ||
		strings.Contains(string(raw), u.email) {
		t.Fatalf("detail = %d %s", rec.Code, raw)
	}

	rec = support.json(http.MethodPost, "/api/staff/kyc/"+doc.String()+"/decision", `{"decision":"approve"}`)
	var out struct {
		Status        string `json:"status"`
		AccountMasked string `json:"account_masked"`
	}
	decodeJSON(t, rec.Body.Bytes(), &out)
	if rec.Code != 200 || out.Status != "approved" || !regexp.MustCompile(`^X{8}[0-9]{4}$`).MatchString(out.AccountMasked) {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	var userStatus, kycStatus string
	var reviewer uuid.UUID
	var balance int64
	_ = a.pool.QueryRow(context.Background(), `SELECT u.status, k.status, k.reviewed_by, a.balance_paise FROM users u
	    JOIN kyc_documents k ON k.user_id = u.id JOIN accounts a ON a.user_id = u.id WHERE u.id = $1`, u.id).Scan(&userStatus, &kycStatus, &reviewer, &balance)
	if userStatus != "active" || kycStatus != "approved" || reviewer != supportUser.id || balance != 10_000_00 {
		t.Fatalf("after approval: user %s, kyc %s, reviewer %v, balance %d", userStatus, kycStatus, reviewer, balance)
	}
	if a.audited(t, "kyc_approved", doc.String()) != 1 {
		t.Fatal("approval not audited")
	}
	if m := a.mail.to(u.email); len(m) != 1 || m[0].template != mail.KYCApproved || m[0].data["Account"] != out.AccountMasked {
		t.Fatalf("emails to the customer: %+v", m)
	}
	if rec := support.json(http.MethodPost, "/api/staff/kyc/"+doc.String()+"/decision", `{"decision":"reject","reason":"late"}`); rec.Code != http.StatusConflict {
		t.Fatalf("second decision = %d, want 409", rec.Code)
	}
	if rec := cust.do(http.MethodGet, "/api/onboarding/status", "", nil); !strings.Contains(rec.Body.String(), `"step":"done","kyc_status":"approved"`) {
		t.Fatalf("customer status = %s", rec.Body.String())
	}

	// Lookup by exact customer ID, masked and audited.
	rec = support.do(http.MethodGet, "/api/staff/customers?customer_id="+u.customerID, "", nil)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, `"balance":"10000.00"`) || !strings.Contains(b, `"kyc_status":"approved"`) ||
		!strings.Contains(b, `"masked_number":"`+out.AccountMasked+`"`) || strings.Contains(b, u.email) {
		t.Fatalf("lookup = %d %s", rec.Code, b)
	}
	if a.audited(t, "customer_viewed", u.id.String()) != 1 {
		t.Fatal("lookup not audited")
	}
	for q, want := range map[string]int{"SB00000000": 404, "sb" + u.customerID[2:]: 422, u.customerID[:6]: 422, "": 422} {
		if rec := support.do(http.MethodGet, "/api/staff/customers?customer_id="+q, "", nil); rec.Code != want {
			t.Errorf("lookup %q = %d, want %d", q, rec.Code, want)
		}
	}
}

func TestKYCRejectionLetsTheCustomerUploadAgain(t *testing.T) {
	a := newTestAPI(t)
	cust, u, doc := a.uploadedKYC(t)
	manager, _ := a.staffClient(t, "manager")
	path := "/api/staff/kyc/" + doc.String() + "/decision"
	for _, b := range []string{`{"decision":"reject"}`, `{"decision":"reject","reason":"   "}`, `{"decision":"maybe"}`,
		`{"decision":"reject","reason":"` + strings.Repeat("x", 501) + `"}`, `{"decision":"reject","reason":"bad\u0000photo"}`} {
		if rec := manager.json(http.MethodPost, path, b); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%.40s = %d, want 422", b, rec.Code)
		}
	}
	if rec := manager.json(http.MethodPost, path, `{"decision":"reject","reason":"The photo is blurred."}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"rejected"`) {
		t.Fatalf("reject = %d %s", rec.Code, rec.Body.String())
	}
	if m := a.mail.to(u.email); len(m) != 1 || m[0].template != mail.KYCRejected || m[0].data["Reason"] != "The photo is blurred." {
		t.Fatalf("emails: %+v", m)
	}
	var reason string
	_ = a.pool.QueryRow(context.Background(), "SELECT details->>'reason' FROM audit_log WHERE action = 'kyc_rejected' AND target_id = $1", doc.String()).Scan(&reason)
	if reason != "The photo is blurred." {
		t.Fatalf("rejection audit reason %q", reason)
	}
	if got := cust.upload("better.pdf", []byte(samplePDF)); got != http.StatusAccepted {
		t.Fatalf("re-upload = %d", got)
	}
	// The old, rejected document can't be decided again now the customer is waiting on the new one.
	if rec := manager.json(http.MethodPost, path, `{"decision":"approve"}`); rec.Code != http.StatusConflict {
		t.Fatalf("approving the old rejected document = %d, want 409", rec.Code)
	}
	var accts int
	_ = a.pool.QueryRow(context.Background(), "SELECT count(*) FROM accounts WHERE user_id = $1", u.id).Scan(&accts)
	if accts != 0 {
		t.Fatal("a rejected customer got an account")
	}
}

func TestSimultaneousKYCDecisionsOpenOneAccount(t *testing.T) {
	a := newTestAPI(t)
	_, u, doc := a.uploadedKYC(t)
	var clients []*client
	for _, role := range []string{"support", "manager", "support", "manager"} {
		c, _ := a.staffClient(t, role)
		clients = append(clients, c)
	}
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := c.json(http.MethodPost, "/api/staff/kyc/"+doc.String()+"/decision", `{"decision":"approve"}`).Code
			mu.Lock()
			codes[got]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	var accts int
	var balance int64
	_ = a.pool.QueryRow(context.Background(), "SELECT count(*), COALESCE(sum(balance_paise), 0) FROM accounts WHERE user_id = $1", u.id).Scan(&accts, &balance)
	if codes[200] != 1 || codes[409] != 3 || accts != 1 || balance != 10_000_00 {
		t.Fatalf("responses %v, %d accounts, balance %d", codes, accts, balance)
	}
}

func TestStaffRoutesByRole(t *testing.T) {
	a := newTestAPI(t)
	cust, _ := a.activeCustomer(t)
	support, _ := a.staffClient(t, "support")
	maker, _ := a.staffClient(t, "manager") // not support: their own request is refused as the maker's anyway
	rec := maker.json(http.MethodPost, "/api/staff/requests", `{"type":"reset_authenticator","target_customer_id":"`+cust.customerID+`","reason":"Lost phone"}`)
	var created struct {
		RequestID string `json:"request_id"`
	}
	decodeJSON(t, rec.Body.Bytes(), &created)
	if rec.Code != http.StatusCreated {
		t.Fatalf("raise = %d %s", rec.Code, rec.Body.String())
	}
	reqPath := "/api/staff/requests/" + created.RequestID

	// Support cannot approve (or reject).
	if rec := support.json(http.MethodPost, reqPath+"/approve", `{"totp_code":"123456"}`); rec.Code != http.StatusForbidden {
		t.Errorf("support approve = %d, want 403", rec.Code)
	}
	if rec := support.json(http.MethodPost, reqPath+"/reject", `{"reason":"no"}`); rec.Code != http.StatusForbidden {
		t.Errorf("support reject = %d, want 403", rec.Code)
	}
	for _, role := range []string{"auditor", "customer"} {
		c := a.client(t)
		c.signIn(a.newUser(t, role, "active", role == "customer"))
		for _, r := range []struct{ method, path string }{
			{"GET", "/api/staff/kyc"}, {"GET", "/api/staff/kyc/" + uuid.NewString()}, {"POST", "/api/staff/kyc/" + uuid.NewString() + "/decision"},
			{"GET", "/api/staff/customers?customer_id=" + cust.customerID}, {"POST", "/api/staff/requests"}, {"GET", "/api/staff/requests"},
			{"POST", reqPath + "/approve"}, {"POST", reqPath + "/reject"},
		} {
			if rec := c.json(r.method, r.path, "{}"); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s %s = %d, want 403", role, r.method, r.path, rec.Code)
			}
		}
	}
}

func (c *client) raise(body string) (int, string) {
	c.t.Helper()
	rec := c.json(http.MethodPost, "/api/staff/requests", body)
	var out struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.RequestID
}

// A manager cannot approve their own request, enforced by the
// service and by the CHECK constraint; every decision is in the audit log.
func TestMakerCannotDecideTheirOwnRequest(t *testing.T) {
	a := newTestAPI(t)
	cust, acct := a.activeCustomer(t)
	maker, makerUser := a.staffClient(t, "manager")
	code, id := maker.raise(`{"type":"freeze_account","target_customer_id":"` + cust.customerID + `","account_id":"` + acct.ID.String() + `","reason":"Fraud report"}`)
	if code != http.StatusCreated || a.audited(t, "staff_request_raised", id) != 1 {
		t.Fatalf("raise = %d, audited %d", code, a.audited(t, "staff_request_raised", id))
	}
	if rec := maker.json(http.MethodPost, "/api/staff/requests/"+id+"/approve", `{"totp_code":"`+a.stepUpCode(t, makerUser)+`"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("maker approves own request = %d, want 403", rec.Code)
	}
	if rec := maker.json(http.MethodPost, "/api/staff/requests/"+id+"/reject", `{"reason":"never mind"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("maker rejects own request = %d, want 403", rec.Code)
	}
	// The database refuses it too, whatever the Go code does.
	_, err := a.pool.Exec(context.Background(), "UPDATE staff_requests SET status = 'approved', checker_id = maker_id, decided_at = now() WHERE id = $1", id)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatalf("checker = maker in SQL: %v, want check_violation", err)
	}

	checker, checkerUser := a.staffClient(t, "manager")
	if rec := checker.json(http.MethodPost, "/api/staff/requests/"+id+"/approve", `{"totp_code":"000000"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("approve with a wrong code = %d, want 422", rec.Code)
	}
	if rec := checker.json(http.MethodPost, "/api/staff/requests/"+id+"/approve", `{"totp_code":"`+a.stepUpCode(t, checkerUser)+`"}`); rec.Code != 200 {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	var status string
	var checkerID uuid.UUID
	_ = a.pool.QueryRow(context.Background(), "SELECT r.status, r.checker_id FROM staff_requests r WHERE r.id = $1", id).Scan(&status, &checkerID)
	if status != "approved" || checkerID != checkerUser.id || a.audited(t, "staff_request_approved", id) != 1 {
		t.Fatalf("request %s by %v, audited %d", status, checkerID, a.audited(t, "staff_request_approved", id))
	}
	if rec := checker.json(http.MethodPost, "/api/staff/requests/"+id+"/reject", `{"reason":"too late"}`); rec.Code != http.StatusConflict {
		t.Fatalf("reject after approval = %d, want 409", rec.Code)
	}

	// A rejection is audited with its reason and has no effect.
	_, id2 := maker.raise(`{"type":"unfreeze_account","target_customer_id":"` + cust.customerID + `","account_id":"` + acct.ID.String() + `","reason":"Resolved"}`)
	if rec := checker.json(http.MethodPost, "/api/staff/requests/"+id2+"/reject", `{"reason":"Still under investigation"}`); rec.Code != 200 {
		t.Fatalf("reject = %d", rec.Code)
	}
	var why, acctStatus string
	_ = a.pool.QueryRow(context.Background(), "SELECT details->>'reason' FROM audit_log WHERE action = 'staff_request_rejected' AND target_id = $1", id2).Scan(&why)
	_ = a.pool.QueryRow(context.Background(), "SELECT status FROM accounts WHERE id = $1", acct.ID).Scan(&acctStatus)
	if why != "Still under investigation" || acctStatus != "frozen" {
		t.Fatalf("rejection reason %q, account %s", why, acctStatus)
	}
}

func TestRequestsAreValidatedWhenRaised(t *testing.T) {
	a := newTestAPI(t)
	cust, acct := a.activeCustomer(t)
	other, otherAcct := a.activeCustomer(t)
	_ = other
	support, _ := a.staffClient(t, "support")
	req := func(typ, account, amount, reason string) string {
		b := `{"type":"` + typ + `","target_customer_id":"` + cust.customerID + `","reason":"` + reason + `"`
		if account != "" {
			b += `,"account_id":"` + account + `"`
		}
		if amount != "" {
			b += `,"amount":"` + amount + `"`
		}
		return b + "}"
	}
	id := acct.ID.String()
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"type not whitelisted":       {req("close_account", id, "", "x"), 422},
		"freeze without an account":  {req("freeze_account", "", "", "x"), 422},
		"freeze with an amount":      {req("freeze_account", id, "10", "x"), 422},
		"reset with an account":      {req("reset_authenticator", id, "", "x"), 422},
		"deposit without amount":     {req("cash_deposit", id, "", "x"), 422},
		"deposit of zero":            {req("cash_deposit", id, "0.00", "x"), 422},
		"deposit over 1,00,000":      {req("cash_deposit", id, "100000.01", "x"), 422},
		"deposit with float syntax":  {req("cash_deposit", id, "1e5", "x"), 422},
		"blank reason":               {req("freeze_account", id, "", "  "), 422},
		"another customer's account": {req("freeze_account", otherAcct.ID.String(), "", "x"), 404},
		"unknown account":            {req("freeze_account", uuid.NewString(), "", "x"), 404},
		"unknown customer":           {strings.Replace(req("freeze_account", id, "", "x"), cust.customerID, "SB00000000", 1), 404},
		"unknown field":              {strings.Replace(req("freeze_account", id, "", "x"), "{", `{"status":"approved",`, 1), 400},
		"deposit of exactly the cap": {req("cash_deposit", id, "100000.00", "x"), 201},
	} {
		if code, _ := support.raise(tc.body); code != tc.want {
			t.Errorf("%s = %d, want %d", name, code, tc.want)
		}
	}
}

// approved raises a request as support and has a manager approve it.
func (a *testAPI) approved(t *testing.T, body string) (string, int) {
	t.Helper()
	support, _ := a.staffClient(t, "support")
	code, id := support.raise(body)
	if code != http.StatusCreated {
		t.Fatalf("raise = %d", code)
	}
	manager, m := a.staffClient(t, "manager")
	return id, manager.json(http.MethodPost, "/api/staff/requests/"+id+"/approve", `{"totp_code":"`+a.stepUpCode(t, m)+`"}`).Code
}

func TestApprovedRequestsTakeEffect(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	cust, acct := a.activeCustomer(t)
	target := `"target_customer_id":"` + cust.customerID + `","account_id":"` + acct.ID.String() + `"`
	status := func() (user, account string) {
		_ = a.pool.QueryRow(ctx, "SELECT u.status, a.status FROM users u JOIN accounts a ON a.user_id = u.id WHERE a.id = $1", acct.ID).Scan(&user, &account)
		return
	}

	// Cash deposit: from the treasury through the ledger, initiated by the maker.
	id, code := a.approved(t, `{"type":"cash_deposit",`+target+`,"amount":"2500.50","reason":"Branch deposit"}`)
	var balance int64
	var kind, ref string
	var maker, initiator uuid.UUID
	_ = a.pool.QueryRow(ctx, "SELECT balance_paise FROM accounts WHERE id = $1", acct.ID).Scan(&balance)
	_ = a.pool.QueryRow(ctx, `SELECT t.kind, t.reference, t.initiated_by, r.maker_id FROM transfers t, staff_requests r
	    WHERE r.id = $1 AND t.to_account_id = $2 AND t.kind = 'cash_deposit'`, id, acct.ID).Scan(&kind, &ref, &initiator, &maker)
	if code != 200 || balance != 10_000_00+2500_50 || initiator != maker || ref == "" {
		t.Fatalf("deposit = %d, balance %d, %s %s by %v (maker %v)", code, balance, kind, ref, initiator, maker)
	}
	var auditedRef string
	_ = a.pool.QueryRow(ctx, "SELECT details->>'reference' FROM audit_log WHERE action = 'staff_request_approved' AND target_id = $1", id).Scan(&auditedRef)
	if auditedRef != ref {
		t.Fatalf("deposit audit reference %q, want %q", auditedRef, ref)
	}
	if n := a.notificationsOf(t, cust.id); len(n) == 0 || n[0] != "credit_alert: ₹2500.50 was received in account "+accounts.Mask(acct.AccountNumber)+
		" (reference "+ref+"). Balance: ₹12500.50." {
		t.Fatalf("deposit notification %q", n)
	}

	// Freeze, then freezing again can't apply (the request stays pending).
	if _, code := a.approved(t, `{"type":"freeze_account",`+target+`,"reason":"Fraud report"}`); code != 200 {
		t.Fatalf("freeze = %d", code)
	}
	if u, acc := status(); u != "active" || acc != "frozen" {
		t.Fatalf("after freeze: user %s, account %s", u, acc)
	}
	if n := a.notificationsOf(t, cust.id); !strings.HasPrefix(n[0], "security_alert: Your account "+accounts.Mask(acct.AccountNumber)+" was frozen by the bank on ") {
		t.Fatalf("freeze notification %q", n[0])
	}
	id, code = a.approved(t, `{"type":"freeze_account",`+target+`,"reason":"Again"}`)
	var reqStatus string
	_ = a.pool.QueryRow(ctx, "SELECT status FROM staff_requests WHERE id = $1", id).Scan(&reqStatus)
	if code != http.StatusConflict || reqStatus != "pending" {
		t.Fatalf("freezing a frozen account = %d, request %s; want 409 and still pending", code, reqStatus)
	}
	// A deposit into a frozen account is refused at approval.
	if _, code := a.approved(t, `{"type":"cash_deposit",`+target+`,"amount":"5","reason":"x"}`); code != http.StatusConflict {
		t.Fatalf("deposit into a frozen account = %d, want 409", code)
	}

	// Unfreeze after a self-freeze (which freezes the user too): only staff lift it.
	if _, err := a.pool.Exec(ctx, "UPDATE users SET status = 'frozen' WHERE id = $1", cust.id); err != nil {
		t.Fatal(err)
	}
	if _, code := a.approved(t, `{"type":"unfreeze_account",`+target+`,"reason":"Customer called in"}`); code != 200 {
		t.Fatalf("unfreeze = %d", code)
	}
	if u, acc := status(); u != "active" || acc != "active" {
		t.Fatalf("after unfreeze: user %s, account %s", u, acc)
	}
	if n := a.notificationsOf(t, cust.id); !strings.Contains(n[0], "was unfrozen by the bank") {
		t.Fatalf("unfreeze notification %q", n[0])
	}
}

func TestAuthenticatorResetMakesTheCustomerReenrol(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	cust, _ := a.activeCustomer(t)
	session := a.client(t)
	session.signIn(cust)

	if _, code := a.approved(t, `{"type":"reset_authenticator","target_customer_id":"`+cust.customerID+`","reason":"Lost phone, ID checked"}`); code != 200 {
		t.Fatalf("reset = %d", code)
	}
	var totps, codes, sessions int
	_ = a.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM totp_credentials WHERE user_id = $1), (SELECT count(*) FROM recovery_codes WHERE user_id = $1),
	    (SELECT count(*) FROM user_sessions WHERE user_id = $1)`, cust.id).Scan(&totps, &codes, &sessions)
	if totps != 0 || codes != 0 || sessions != 0 {
		t.Fatalf("after reset: %d authenticators, %d recovery codes, %d sessions", totps, codes, sessions)
	}
	if rec := session.do(http.MethodGet, "/api/auth/me", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the customer's session = %d, want 401", rec.Code)
	}
	if m := a.mail.to(cust.email); len(m) != 1 || m[0].template != mail.SecurityAlert || !strings.Contains(m[0].data["Change"], "authenticator") {
		t.Fatalf("emails: %+v", m)
	}
	c := a.client(t)
	rec := c.json(http.MethodPost, "/api/auth/login", `{"customer_id":"`+cust.customerID+`","password":"`+harnessPassword+`"}`)
	if !strings.Contains(rec.Body.String(), `"next":"totp_enroll"`) {
		t.Fatalf("next sign-in = %d %s, want totp_enroll", rec.Code, rec.Body.String())
	}
}

func TestExpiredRequestsCannotBeDecided(t *testing.T) {
	a := newTestAPI(t)
	cust, acct := a.activeCustomer(t)
	support, _ := a.staffClient(t, "support")
	_, id := support.raise(`{"type":"freeze_account","target_customer_id":"` + cust.customerID + `","account_id":"` + acct.ID.String() + `","reason":"x"}`)
	if _, err := a.pool.Exec(context.Background(), "UPDATE staff_requests SET expires_at = now() - interval '1 second' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	manager, m := a.staffClient(t, "manager")
	if rec := manager.json(http.MethodPost, "/api/staff/requests/"+id+"/approve", `{"totp_code":"`+a.stepUpCode(t, m)+`"}`); rec.Code != http.StatusConflict {
		t.Fatalf("approve expired = %d, want 409", rec.Code)
	}
	var status, acctStatus string
	_ = a.pool.QueryRow(context.Background(), "SELECT status FROM staff_requests WHERE id = $1", id).Scan(&status)
	_ = a.pool.QueryRow(context.Background(), "SELECT status FROM accounts WHERE id = $1", acct.ID).Scan(&acctStatus)
	if status != "expired" || acctStatus != "active" {
		t.Fatalf("request %s, account %s; want expired and untouched", status, acctStatus)
	}
}

func TestSimultaneousApprovalsDepositOnce(t *testing.T) {
	a := newTestAPI(t)
	cust, acct := a.activeCustomer(t)
	support, _ := a.staffClient(t, "support")
	_, id := support.raise(`{"type":"cash_deposit","target_customer_id":"` + cust.customerID + `","account_id":"` + acct.ID.String() + `","amount":"100000","reason":"x"}`)
	type mgr struct {
		c    *client
		code string
	}
	var managers []mgr
	for range 4 {
		c, u := a.staffClient(t, "manager")
		managers = append(managers, mgr{c, a.stepUpCode(t, u)})
	}
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range managers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := m.c.json(http.MethodPost, "/api/staff/requests/"+id+"/approve", `{"totp_code":"`+m.code+`"}`).Code
			mu.Lock()
			codes[got]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	var balance int64
	_ = a.pool.QueryRow(context.Background(), "SELECT balance_paise FROM accounts WHERE id = $1", acct.ID).Scan(&balance)
	if codes[200] != 1 || codes[409] != 3 || balance != 10_000_00+1_00_000_00 {
		t.Fatalf("responses %v, balance %d; want one approval and one deposit", codes, balance)
	}
}

func TestStaffQueuesPage(t *testing.T) {
	a := newTestAPI(t)
	support, _ := a.staffClient(t, "support")
	for _, path := range []string{"/api/staff/kyc", "/api/staff/requests?status=approved"} {
		seen := map[string]bool{}
		cursor := ""
		for page := 0; page < 3; page++ {
			rec := support.do(http.MethodGet, path+map[bool]string{true: "?", false: "&"}[!strings.Contains(path, "?")]+"limit=2&cursor="+cursor, "", nil)
			var out struct {
				Items      []map[string]any `json:"items"`
				NextCursor *string          `json:"next_cursor"`
			}
			decodeJSON(t, rec.Body.Bytes(), &out)
			if rec.Code != 200 || len(out.Items) > 2 {
				t.Fatalf("%s page %d = %d %s", path, page, rec.Code, rec.Body.String())
			}
			for _, it := range out.Items {
				key := it["kyc_id"]
				if key == nil {
					key = it["request_id"]
				}
				if seen[key.(string)] {
					t.Fatalf("%s: %v repeated across pages", path, key)
				}
				seen[key.(string)] = true
			}
			if out.NextCursor == nil {
				break
			}
			cursor = *out.NextCursor
		}
	}
	for _, q := range []string{"/api/staff/kyc?status=all", "/api/staff/requests?status=deleted", "/api/staff/kyc?limit=51", "/api/staff/kyc?cursor=bad"} {
		if rec := support.do(http.MethodGet, q, "", nil); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d, want 422", q, rec.Code)
		}
	}
}
