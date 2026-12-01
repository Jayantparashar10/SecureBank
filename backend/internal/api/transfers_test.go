package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"securebank/internal/accounts"
	"securebank/internal/mail"
	"securebank/internal/platform/db"
	"securebank/internal/platform/money"
	"securebank/internal/store"
)

type sender struct {
	c       *client
	u       user
	from    store.Account
	to      store.Account
	payeeID string
	toUser  user // the payee's owner
}

// newSender is a signed-in customer with ₹10,000 and an active payee.
func (a *testAPI) newSender(t *testing.T) sender {
	t.Helper()
	c, u, from := a.payer(t)
	toUser, to := a.activeCustomer(t)
	var payeeID string
	if err := a.pool.QueryRow(context.Background(), `INSERT INTO payees (owner_user_id, payee_account_id, nickname, status, active_at)
	    VALUES ($1, $2, 'Kiran', 'active', now() - interval '1 day') RETURNING id`, u.id, to.ID).Scan(&payeeID); err != nil {
		t.Fatal(err)
	}
	return sender{c, u, from, to, payeeID, toUser}
}

func (s sender) body(amount, remark string) string {
	return `{"from_account_id":"` + s.from.ID.String() + `","payee_id":"` + s.payeeID + `","amount":"` + amount + `","remark":"` + remark + `"}`
}

type created struct {
	TransferID string `json:"transfer_id"`
	Reference  string `json:"reference"`
	Status     string `json:"status"`
	Summary    struct {
		Amount, FromMasked, PayeeMasked string
	} `json:"summary"`
}

func (s sender) create(key, body string) (*httptest.ResponseRecorder, created) {
	s.c.header = http.Header{"Idempotency-Key": {key}}
	defer func() { s.c.header = nil }()
	rec := s.c.json(http.MethodPost, "/api/transfers", body)
	var out created
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

type challenge struct {
	ChallengeID string `json:"challenge_id"`
}

func (s sender) pin(id, pin string) (*httptest.ResponseRecorder, challenge) {
	rec := s.c.json(http.MethodPost, "/api/transfers/"+id+"/pin", `{"pin":"`+pin+`"}`)
	var out challenge
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func (s sender) confirm(id, challengeID, code string) *httptest.ResponseRecorder {
	return s.c.json(http.MethodPost, "/api/transfers/"+id+"/confirm", `{"challenge_id":"`+challengeID+`","otp":"`+code+`"}`)
}

// transferCode is the code in the newest transfer email for the reference.
func (a *testAPI) transferCode(t *testing.T, u user, reference string) string {
	t.Helper()
	m := a.mail.to(u.email)
	for i := len(m) - 1; i >= 0; i-- {
		if m[i].template == mail.TransferOTP && m[i].data["Reference"] == reference {
			return m[i].data["Code"]
		}
	}
	t.Fatalf("no transfer email for %s", reference)
	return ""
}

func (a *testAPI) balanceOf(t *testing.T, acct store.Account) string {
	var b int64
	_ = a.pool.QueryRow(context.Background(), "SELECT balance_paise FROM accounts WHERE id = $1", acct.ID).Scan(&b)
	return money.Paise(b).String()
}

func (a *testAPI) transferStatus(t *testing.T, id string) string {
	var st string
	_ = a.pool.QueryRow(context.Background(), "SELECT status FROM transfers WHERE id = $1", id).Scan(&st)
	return st
}

// ageOTPs moves the user's codes past the 60 s spacing instead of waiting.
func (a *testAPI) ageOTPs(t *testing.T, u user) {
	if _, err := a.pool.Exec(context.Background(), "UPDATE otp_challenges SET created_at = created_at - interval '61 seconds' WHERE user_id = $1", u.id); err != nil {
		t.Fatal(err)
	}
}

func TestTransferEndToEnd(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	rec, tr := s.create(uuid.NewString(), s.body("1500", "Rent for March"))
	if rec.Code != http.StatusCreated || tr.Status != "awaiting_pin" || !strings.HasPrefix(tr.Reference, "TXN") ||
		!strings.Contains(rec.Body.String(), `"summary":{"amount":"1500.00","from_masked":"`+accounts.Mask(s.from.AccountNumber)+`","payee_masked":"K**** Rao"}`) {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	// A draft says when it expires (the create's expires_at).
	var draft struct {
		ExpiresAt string `json:"expires_at"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &draft)
	if got := s.c.do(http.MethodGet, "/api/transfers/"+tr.TransferID, "", nil).Body.String(); draft.ExpiresAt == "" ||
		!strings.Contains(got, `"expires_at":"`+draft.ExpiresAt+`"`) {
		t.Fatalf("draft detail = %s, want expires_at %q", got, draft.ExpiresAt)
	}
	if rec, _ := s.pin(tr.TransferID, "000000"); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "2 attempts") {
		t.Fatalf("wrong PIN = %d %s", rec.Code, rec.Body.String())
	}
	rec, ch := s.pin(tr.TransferID, "135790")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"awaiting_otp"`) || ch.ChallengeID == "" {
		t.Fatalf("PIN = %d %s", rec.Code, rec.Body.String())
	}
	m := a.mail.to(s.u.email)
	last := m[len(m)-1]
	if last.template != mail.TransferOTP || last.data["Amount"] != "1500.00" || last.data["Payee"] != "K**** Rao" || last.data["Reference"] != tr.Reference {
		t.Fatalf("code email %+v", last)
	}
	code := a.transferCode(t, s.u, tr.Reference)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if rec := s.confirm(tr.TransferID, ch.ChallengeID, wrong); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong code = %d", rec.Code)
	}
	if a.balanceOf(t, s.from) != "10000.00" {
		t.Fatal("money moved before confirmation")
	}
	rec = s.confirm(tr.TransferID, ch.ChallengeID, code)
	if rec.Code != 200 || rec.Body.String() != `{"status":"completed","reference":"`+tr.Reference+`","new_balance":"8500.00"}`+"\n" {
		t.Fatalf("confirm = %d %q", rec.Code, rec.Body.String())
	}
	if a.balanceOf(t, s.from) != "8500.00" || a.balanceOf(t, s.to) != "11500.00" {
		t.Fatalf("balances %s / %s", a.balanceOf(t, s.from), a.balanceOf(t, s.to))
	}
	payeeOwner := user{}
	_ = a.pool.QueryRow(context.Background(), "SELECT u.email FROM users u JOIN accounts a ON a.user_id = u.id WHERE a.id = $1", s.to.ID).Scan(&payeeOwner.email)
	if d := a.mail.to(s.u.email); d[len(d)-1].template != mail.DebitAlert || d[len(d)-1].data["Balance"] != "8500.00" {
		t.Fatalf("debit alert %+v", d[len(d)-1])
	}
	if c := a.mail.to(payeeOwner.email); len(c) == 0 || c[len(c)-1].template != mail.CreditAlert || c[len(c)-1].data["Balance"] != "11500.00" {
		t.Fatalf("credit alert %+v", c)
	}
	if rec := s.confirm(tr.TransferID, ch.ChallengeID, code); rec.Code != http.StatusConflict {
		t.Fatalf("second confirm = %d, want 409", rec.Code)
	}
	rec = s.c.do(http.MethodGet, "/api/transfers/"+tr.TransferID, "", nil)
	var detail struct {
		Status  string                    `json:"status"`
		Remark  string                    `json:"remark"`
		History []struct{ Status string } `json:"history"`
	}
	decodeJSON(t, rec.Body.Bytes(), &detail)
	if !strings.Contains(rec.Body.String(), `"expires_at":null`) {
		t.Fatalf("a finished transfer has no expiry: %s", rec.Body.String())
	}
	if detail.Status != "completed" || detail.Remark != "Rent for March" || len(detail.History) != 3 ||
		detail.History[0].Status != "awaiting_pin" || detail.History[1].Status != "awaiting_otp" || detail.History[2].Status != "completed" {
		t.Fatalf("detail = %s", rec.Body.String())
	}
}

func TestIdempotencyKey(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	for name, key := range map[string]string{"missing": "", "not a UUID": "abc"} {
		if rec, _ := s.create(key, s.body("10", "")); rec.Code != http.StatusBadRequest {
			t.Errorf("%s key = %d, want 400", name, rec.Code)
		}
	}
	key := uuid.NewString()
	var ids sync.Map
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc := *s.c
			ss := s
			ss.c = &cc
			rec, tr := ss.create(key, s.body("10", "same"))
			if rec.Code != http.StatusCreated {
				t.Errorf("same key = %d %s", rec.Code, rec.Body.String())
			}
			ids.Store(tr.TransferID, true)
		}()
	}
	wg.Wait()
	n := 0
	ids.Range(func(any, any) bool { n++; return true })
	var rows int
	_ = a.pool.QueryRow(context.Background(), "SELECT count(*) FROM transfers WHERE initiated_by = $1", s.u.id).Scan(&rows)
	if n != 1 || rows != 1 {
		t.Fatalf("same key and body: %d transfer IDs, %d rows; want 1", n, rows)
	}
	for _, b := range []string{s.body("11", "same"), s.body("10", "different")} {
		if rec, _ := s.create(key, b); rec.Code != http.StatusConflict {
			t.Errorf("same key, different body = %d, want 409", rec.Code)
		}
	}
}

func TestDraftsAreChecked(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	s := a.newSender(t)
	other := a.newSender(t)
	try := func(body string) int {
		rec, _ := s.create(uuid.NewString(), body)
		return rec.Code
	}
	// ₹30,000 in the account, so only the ₹25,000 cap stops the first case.
	if err := db.WithTx(ctx, a.pool, func(q *store.Queries) error {
		_, err := accounts.Deposit(ctx, q, s.from.ID, 20_000_00, s.u.id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if rec, _ := other.create(uuid.NewString(), other.body("10000.01", "")); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("over the ₹10,000 balance = %d, want 422", rec.Code)
	}
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"over ₹25,000":               {s.body("25000.01", ""), 422},
		"zero":                       {s.body("0", ""), 422},
		"float syntax":               {s.body("1e3", ""), 422},
		"three decimals":             {s.body("10.001", ""), 422},
		"remark over 100":            {s.body("10", strings.Repeat("x", 101)), 422},
		"NUL in the remark":          {s.body("10", `a\u0000b`), 422},
		"another customer's account": {strings.Replace(s.body("10", ""), s.from.ID.String(), other.from.ID.String(), 1), 404},
		"another customer's payee":   {strings.Replace(s.body("10", ""), s.payeeID, other.payeeID, 1), 404},
		"unknown field":              {strings.Replace(s.body("10", ""), "{", `{"status":"completed",`, 1), 400},
		"exactly ₹25,000":            {s.body("25000", ""), 201},
	} {
		if got := try(tc.body); got != tc.want {
			t.Errorf("%s = %d, want %d", name, got, tc.want)
		}
	}

	// A transfer to a cooling payee is refused.
	var cooling string
	_, third := a.activeCustomer(t)
	_ = a.pool.QueryRow(ctx, `INSERT INTO payees (owner_user_id, payee_account_id, nickname, status, active_at)
	    VALUES ($1, $2, 'New', 'cooling', now() + interval '9 minutes') RETURNING id`, s.u.id, third.ID).Scan(&cooling)
	rec, _ := s.create(uuid.NewString(), strings.Replace(s.body("10", ""), s.payeeID, cooling, 1))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "10 minutes") {
		t.Fatalf("cooling payee = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// Daily and hourly limits count completed and held transfers.
	held := func(amount int64, ago string) {
		if _, err := a.pool.Exec(ctx, `INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by, amount_paise,
		    status, hold_reason, idempotency_key, created_at, decided_at) VALUES ($1, 'transfer', $2, $3, $4, $5, $6, 'held', 'test', $7,
		    now() - $8::interval, now() - $8::interval)`,
			accounts.NewReference(), other.from.ID, other.to.ID, other.payeeID, other.u.id, amount, uuid.New(), ago); err != nil {
			t.Fatal(err)
		}
	}
	// Inside today's India day whatever the time of day (the daily limit resets at IST
	// midnight): halfway between midnight and now, at most 2 hours ago.
	ist := time.FixedZone("IST", 5*3600+1800)
	now := time.Now().In(ist)
	ago := min(2*time.Hour, now.Sub(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, ist))/2)
	held(45_000_00, fmt.Sprintf("%d milliseconds", ago.Milliseconds()))
	if rec, _ := other.create(uuid.NewString(), other.body("5000.01", "")); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "daily limit") {
		t.Fatalf("over the daily limit = %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := other.create(uuid.NewString(), other.body("5000", "")); rec.Code != http.StatusCreated {
		t.Fatalf("exactly the daily limit = %d", rec.Code)
	}
	for range 5 {
		held(1, "10 minutes")
	}
	if rec, _ := other.create(uuid.NewString(), other.body("1", "")); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("6th in an hour = %d (Retry-After %q), want 429", rec.Code, rec.Header().Get("Retry-After"))
	}

	if _, err := a.pool.Exec(ctx, "UPDATE accounts SET status = 'frozen' WHERE id = $1", s.from.ID); err != nil {
		t.Fatal(err)
	}
	if got := try(s.body("10", "")); got != http.StatusConflict {
		t.Fatalf("frozen source = %d, want 409", got)
	}
}

func TestThirdWrongPINCancelsTheTransfer(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	_, tr := s.create(uuid.NewString(), s.body("10", ""))
	for i, want := range []int{422, 422, 423} {
		if rec, _ := s.pin(tr.TransferID, "000000"); rec.Code != want {
			t.Fatalf("wrong PIN %d = %d, want %d", i+1, rec.Code, want)
		}
	}
	if st := a.transferStatus(t, tr.TransferID); st != "cancelled" {
		t.Fatalf("after the 3rd wrong PIN: %s, want cancelled", st)
	}
	var reason string
	_ = a.pool.QueryRow(context.Background(), "SELECT details->>'reason' FROM audit_log WHERE action = 'transfer_cancelled' AND target_id = $1", tr.TransferID).Scan(&reason)
	if reason != "pin_locked" {
		t.Fatalf("cancellation reason %q", reason)
	}
	if rec, _ := s.pin(tr.TransferID, "135790"); rec.Code != http.StatusConflict {
		t.Fatalf("PIN on a cancelled transfer = %d, want 409", rec.Code)
	}
	// The locked PIN also cancels the next transfer at its PIN step, even with the right PIN.
	_, tr2 := s.create(uuid.NewString(), s.body("10", ""))
	if rec, _ := s.pin(tr2.TransferID, "135790"); rec.Code != http.StatusLocked || a.transferStatus(t, tr2.TransferID) != "cancelled" {
		t.Fatalf("right PIN while locked = %d, status %s", rec.Code, a.transferStatus(t, tr2.TransferID))
	}
}

// The code is bound to the exact transfer: one transfer's code can't confirm another.
func TestCodeIsBoundToTheTransfer(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	_, t1 := s.create(uuid.NewString(), s.body("10", ""))
	_, t2 := s.create(uuid.NewString(), s.body("10", ""))
	_, ch1 := s.pin(t1.TransferID, "135790")
	code1 := a.transferCode(t, s.u, t1.Reference)
	// Transfer 2's own code is refused for 60 s (OTP spacing), so transfer 1's
	// code is still open: only the binding stops it confirming transfer 2.
	if rec, _ := s.pin(t2.TransferID, "135790"); rec.Code != http.StatusTooManyRequests || a.transferStatus(t, t2.TransferID) != "awaiting_otp" {
		t.Fatalf("second PIN within 60 s = %d", rec.Code)
	}
	if rec := s.confirm(t2.TransferID, ch1.ChallengeID, code1); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("transfer 1's code on transfer 2 = %d, want 422", rec.Code)
	}
	if a.transferStatus(t, t2.TransferID) != "awaiting_otp" || a.balanceOf(t, s.from) != "10000.00" {
		t.Fatal("transfer 2 moved on transfer 1's code")
	}
	if rec := s.confirm(t1.TransferID, ch1.ChallengeID, code1); rec.Code != 200 {
		t.Fatalf("transfer 1's own code = %d", rec.Code)
	}
}

// Time of check vs time of use: what changed after the draft is caught at confirmation.
func TestConfirmRechecksEverything(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	for name, change := range map[string]struct {
		sql string
		arg func(sender) any
	}{
		"source frozen":      {"UPDATE accounts SET status = 'frozen' WHERE id = $1", func(s sender) any { return s.from.ID }},
		"destination frozen": {"UPDATE accounts SET status = 'frozen' WHERE id = $1", func(s sender) any { return s.to.ID }},
		"payee removed":      {"UPDATE payees SET status = 'removed' WHERE id = $1", func(s sender) any { return s.payeeID }},
	} {
		s := a.newSender(t)
		_, tr := s.create(uuid.NewString(), s.body("100", ""))
		_, ch := s.pin(tr.TransferID, "135790")
		code := a.transferCode(t, s.u, tr.Reference)
		if _, err := a.pool.Exec(ctx, change.sql, change.arg(s)); err != nil {
			t.Fatal(err)
		}
		rec := s.confirm(tr.TransferID, ch.ChallengeID, code)
		var rows int
		_ = a.pool.QueryRow(ctx, "SELECT count(*) FROM ledger_entries WHERE transfer_id = $1", tr.TransferID).Scan(&rows)
		if rec.Code < 400 || a.transferStatus(t, tr.TransferID) != "failed" || rows != 0 || a.audited(t, "transfer_failed", tr.TransferID) != 1 {
			t.Errorf("%s: confirm = %d %s, status %s, %d ledger rows", name, rec.Code, rec.Body.String(), a.transferStatus(t, tr.TransferID), rows)
		}
	}
}

func TestExpiredCancelledAndOtherCustomersTransfers(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	s := a.newSender(t)
	_, tr := s.create(uuid.NewString(), s.body("10", ""))
	if _, err := a.pool.Exec(ctx, "UPDATE transfers SET expires_at = now() - interval '1 second' WHERE id = $1", tr.TransferID); err != nil {
		t.Fatal(err)
	}
	if rec, _ := s.pin(tr.TransferID, "135790"); rec.Code != http.StatusConflict || a.transferStatus(t, tr.TransferID) != "expired" ||
		a.audited(t, "transfer_expired", tr.TransferID) != 1 {
		t.Fatalf("expired draft = %d, status %s", rec.Code, a.transferStatus(t, tr.TransferID))
	}

	_, tr2 := s.create(uuid.NewString(), s.body("10", ""))
	stranger := a.newSender(t)
	for _, r := range []struct{ method, path string }{{"GET", ""}, {"POST", "/pin"}, {"POST", "/otp/resend"}, {"POST", "/confirm"}, {"POST", "/cancel"}} {
		body := "{}"
		switch r.path {
		case "/pin":
			body = `{"pin":"135790"}`
		case "/confirm":
			body = `{"challenge_id":"` + uuid.NewString() + `","otp":"123456"}`
		}
		if rec := stranger.c.json(r.method, "/api/transfers/"+tr2.TransferID+r.path, body); rec.Code != http.StatusNotFound {
			t.Errorf("stranger %s %s = %d, want 404", r.method, r.path, rec.Code)
		}
	}
	if rec := s.c.json(http.MethodPost, "/api/transfers/"+tr2.TransferID+"/cancel", "{}"); rec.Code != 200 || a.transferStatus(t, tr2.TransferID) != "cancelled" {
		t.Fatalf("cancel = %d", rec.Code)
	}
	if rec := s.c.json(http.MethodPost, "/api/transfers/"+tr2.TransferID+"/cancel", "{}"); rec.Code != http.StatusConflict {
		t.Fatalf("second cancel = %d, want 409", rec.Code)
	}
}

func TestResendReplacesTheCode(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	_, tr := s.create(uuid.NewString(), s.body("10", ""))
	_, ch1 := s.pin(tr.TransferID, "135790")
	code1 := a.transferCode(t, s.u, tr.Reference)
	if rec := s.c.json(http.MethodPost, "/api/transfers/"+tr.TransferID+"/otp/resend", "{}"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("resend within 60 s = %d, want 429", rec.Code)
	}
	a.ageOTPs(t, s.u)
	ctx := context.Background()
	if _, err := a.pool.Exec(ctx, "UPDATE transfers SET expires_at = now() + interval '1 minute' WHERE id = $1", tr.TransferID); err != nil {
		t.Fatal(err)
	}
	rec := s.c.json(http.MethodPost, "/api/transfers/"+tr.TransferID+"/otp/resend", "{}")
	var ch2 challenge
	decodeJSON(t, rec.Body.Bytes(), &ch2)
	if rec.Code != 200 || ch2.ChallengeID == ch1.ChallengeID {
		t.Fatalf("resend = %d %s", rec.Code, rec.Body.String())
	}
	var left time.Duration
	if err := a.pool.QueryRow(ctx, "SELECT extract(epoch FROM expires_at - now())::bigint * 1000000000 FROM transfers WHERE id = $1", tr.TransferID).Scan(&left); err != nil || left < 9*time.Minute {
		t.Fatalf("draft expires in %v after a resend (%v), want 10 minutes again", left, err)
	}
	if rec := s.confirm(tr.TransferID, ch1.ChallengeID, code1); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("the replaced code = %d, want 422", rec.Code)
	}
	if rec := s.confirm(tr.TransferID, ch2.ChallengeID, a.transferCode(t, s.u, tr.Reference)); rec.Code != 200 {
		t.Fatalf("the new code = %d %s", rec.Code, rec.Body.String())
	}
}

func TestTransfersAreForCustomersOnly(t *testing.T) {
	a := newTestAPI(t)
	staff, _ := a.staffClient(t, "manager")
	if rec := staff.json(http.MethodPost, "/api/transfers", "{}"); rec.Code != http.StatusForbidden {
		t.Fatalf("staff create = %d, want 403", rec.Code)
	}
}
