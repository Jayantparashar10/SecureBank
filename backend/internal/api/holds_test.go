package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"securebank/internal/mail"
)

// heldTransfer sends ₹6,000 right after signing in: the new-device rule holds it.
func (a *testAPI) heldTransfer(t *testing.T, s sender) created {
	t.Helper()
	a.ageOTPs(t, s.u) // past the 60 s spacing, if the test sent a code before
	balance := a.balanceOf(t, s.from)
	_, tr := s.create(uuid.NewString(), s.body("6000", ""))
	_, ch := s.pin(tr.TransferID, "135790")
	rec := s.confirm(tr.TransferID, ch.ChallengeID, a.transferCode(t, s.u, tr.Reference))
	if rec.Code != 200 || rec.Body.String() != `{"status":"held","reference":"`+tr.Reference+`","new_balance":"`+balance+`"}`+"\n" {
		t.Fatalf("confirm = %d %s, want held", rec.Code, rec.Body.String())
	}
	return tr
}

type heldItem struct {
	TransferID string `json:"transfer_id"`
	Reference  string `json:"reference"`
	CustomerID string `json:"customer_id"`
	Amount     string `json:"amount"`
	HoldReason string `json:"hold_reason"`
	CreatedAt  string `json:"created_at"`
}

// inHeldQueue pages through the manager's queue looking for the transfer.
func inHeldQueue(t *testing.T, c *client, id string) (heldItem, bool) {
	t.Helper()
	cursor := ""
	for range 1000 {
		rec := c.do(http.MethodGet, "/api/staff/transfers/held?limit=50&cursor="+cursor, "", nil)
		if rec.Code != 200 {
			t.Fatalf("held queue = %d %s", rec.Code, rec.Body.String())
		}
		var page struct {
			Items      []heldItem `json:"items"`
			NextCursor *string    `json:"next_cursor"`
		}
		decodeJSON(t, rec.Body.Bytes(), &page)
		for _, it := range page.Items {
			if it.TransferID == id {
				return it, true
			}
		}
		if page.NextCursor == nil {
			return heldItem{}, false
		}
		cursor = *page.NextCursor
	}
	t.Fatal("held queue never ends")
	return heldItem{}, false
}

func (a *testAPI) lastMail(addr string) sentMail {
	m := a.mail.to(addr)
	if len(m) == 0 {
		return sentMail{}
	}
	return m[len(m)-1]
}

func (a *testAPI) auditDetail(t *testing.T, action, targetID, key string) (actor uuid.UUID, role, value string) {
	t.Helper()
	_ = a.pool.QueryRow(context.Background(), `SELECT actor_user_id, actor_role, COALESCE(details->>$3, '') FROM audit_log
	    WHERE action = $1 AND target_id = $2`, action, targetID, key).Scan(&actor, &role, &value)
	return actor, role, value
}

func TestHeldTransferMovesNoMoneyUntilReleased(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	tr := a.heldTransfer(t, s)
	var rows int
	_ = a.pool.QueryRow(context.Background(), "SELECT count(*) FROM ledger_entries WHERE transfer_id = $1", tr.TransferID).Scan(&rows)
	if rows != 0 || a.balanceOf(t, s.from) != "10000.00" || a.balanceOf(t, s.to) != "10000.00" || a.audited(t, "transfer_held", tr.TransferID) != 1 {
		t.Fatalf("held: %d ledger rows, balances %s / %s", rows, a.balanceOf(t, s.from), a.balanceOf(t, s.to))
	}

	manager, managerUser := a.staffClient(t, "manager")
	support, _ := a.staffClient(t, "support")
	for _, c := range []*client{support, s.c} {
		if rec := c.do(http.MethodGet, "/api/staff/transfers/held", "", nil); rec.Code != http.StatusForbidden {
			t.Errorf("held queue for a non-manager = %d, want 403", rec.Code)
		}
		if rec := c.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/release", `{"totp_code":"123456"}`); rec.Code != http.StatusForbidden {
			t.Errorf("release by a non-manager = %d, want 403", rec.Code)
		}
		if rec := c.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/reject", `{"reason":"no"}`); rec.Code != http.StatusForbidden {
			t.Errorf("reject by a non-manager = %d, want 403", rec.Code)
		}
	}
	item, ok := inHeldQueue(t, manager, tr.TransferID)
	if !ok || item.Reference != tr.Reference || item.CustomerID != s.u.customerID || item.Amount != "6000.00" || item.HoldReason != "new_device" || item.CreatedAt == "" {
		t.Fatalf("queue item %+v (found %v)", item, ok)
	}

	release := func(code string) *httptest.ResponseRecorder {
		return manager.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/release", `{"totp_code":"`+code+`"}`)
	}
	if rec := release("000000"); rec.Code == 200 || a.transferStatus(t, tr.TransferID) != "held" {
		t.Fatalf("release with a wrong authenticator code = %d, status %s", rec.Code, a.transferStatus(t, tr.TransferID))
	}
	if rec := release(a.stepUpCode(t, managerUser)); rec.Code != 200 || rec.Body.String() != `{"status":"completed"}`+"\n" {
		t.Fatalf("release = %d %s", rec.Code, rec.Body.String())
	}
	if a.balanceOf(t, s.from) != "4000.00" || a.balanceOf(t, s.to) != "16000.00" {
		t.Fatalf("balances after release %s / %s", a.balanceOf(t, s.from), a.balanceOf(t, s.to))
	}
	if m := a.lastMail(s.u.email); m.template != mail.DebitAlert || m.data["Balance"] != "4000.00" || m.data["Reference"] != tr.Reference {
		t.Fatalf("customer not told: %+v", m)
	}
	if actor, role, decision := a.auditDetail(t, "transfer_completed", tr.TransferID, "decision"); actor != managerUser.id || role != "manager" || decision != "released" {
		t.Fatalf("release audit: %s %s %s", actor, role, decision)
	}
	if _, ok := inHeldQueue(t, manager, tr.TransferID); ok {
		t.Fatal("released transfer still in the queue")
	}
	rec := s.c.do(http.MethodGet, "/api/transfers/"+tr.TransferID, "", nil)
	if !strings.Contains(rec.Body.String(), `"hold_reason":"new_device"`) ||
		!strings.Contains(rec.Body.String(), `"status":"held"`) || !strings.Contains(rec.Body.String(), `"status":"completed"`) {
		t.Fatalf("customer's view: %s", rec.Body.String())
	}
	if rec := release(a.stepUpCode(t, managerUser)); rec.Code != http.StatusConflict {
		t.Fatalf("second release = %d, want 409", rec.Code)
	}
	if rec := manager.json(http.MethodPost, "/api/staff/transfers/"+uuid.NewString()+"/release", `{"totp_code":"123456"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown transfer = %d, want 404", rec.Code)
	}
}

// A release re-runs the ledger post; if the balance no longer covers it, the transfer fails.
func TestReleaseFailsWhenTheBalanceNoLongerCoversIt(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	held := a.heldTransfer(t, s)
	// Meanwhile the customer sends ₹5,000 (not held: not over ₹5,000).
	a.ageOTPs(t, s.u)
	_, tr := s.create(uuid.NewString(), s.body("5000", ""))
	_, ch := s.pin(tr.TransferID, "135790")
	if rec := s.confirm(tr.TransferID, ch.ChallengeID, a.transferCode(t, s.u, tr.Reference)); !strings.Contains(rec.Body.String(), `"completed"`) {
		t.Fatalf("second transfer = %d %s", rec.Code, rec.Body.String())
	}
	manager, managerUser := a.staffClient(t, "manager")
	rec := manager.json(http.MethodPost, "/api/staff/transfers/"+held.TransferID+"/release", `{"totp_code":"`+a.stepUpCode(t, managerUser)+`"}`)
	if rec.Code != 200 || rec.Body.String() != `{"status":"failed"}`+"\n" || a.transferStatus(t, held.TransferID) != "failed" {
		t.Fatalf("release = %d %s, status %s", rec.Code, rec.Body.String(), a.transferStatus(t, held.TransferID))
	}
	if a.balanceOf(t, s.from) != "5000.00" {
		t.Fatalf("balance %s", a.balanceOf(t, s.from))
	}
	if m := a.lastMail(s.u.email); m.template != mail.TransferFailed || m.data["Reference"] != held.Reference {
		t.Fatalf("customer not told: %+v", m)
	}
	if _, _, why := a.auditDetail(t, "transfer_failed", held.TransferID, "reason"); why != "Your balance doesn't cover this amount." {
		t.Fatalf("audit reason %q", why)
	}
}

func TestHeldTransferIsRejected(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	tr := a.heldTransfer(t, s)
	manager, managerUser := a.staffClient(t, "manager")
	reject := func(body string) int {
		return manager.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/reject", body).Code
	}
	for _, body := range []string{`{"reason":""}`, `{"reason":"   "}`, `{"reason":"` + strings.Repeat("x", 501) + `"}`} {
		if got := reject(body); got != http.StatusUnprocessableEntity {
			t.Errorf("reject %.20s… = %d, want 422", body, got)
		}
	}
	if got := reject(`{"reason":"Customer says they didn't make this transfer"}`); got != 200 || a.transferStatus(t, tr.TransferID) != "rejected" {
		t.Fatalf("reject = %d, status %s", got, a.transferStatus(t, tr.TransferID))
	}
	var rows int
	_ = a.pool.QueryRow(context.Background(), "SELECT count(*) FROM ledger_entries WHERE transfer_id = $1", tr.TransferID).Scan(&rows)
	if rows != 0 || a.balanceOf(t, s.from) != "10000.00" {
		t.Fatalf("rejected transfer moved money: %d rows, balance %s", rows, a.balanceOf(t, s.from))
	}
	if m := a.lastMail(s.u.email); m.template != mail.TransferRejected || m.data["Reference"] != tr.Reference || m.data["Amount"] != "6000.00" {
		t.Fatalf("customer not told: %+v", m)
	}
	if actor, role, why := a.auditDetail(t, "transfer_rejected", tr.TransferID, "reason"); actor != managerUser.id || role != "manager" || why != "Customer says they didn't make this transfer" {
		t.Fatalf("reject audit: %s %s %q", actor, role, why)
	}
	if got := reject(`{"reason":"again"}`); got != http.StatusConflict {
		t.Fatalf("second reject = %d, want 409", got)
	}
	if rec := manager.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/release", `{"totp_code":"`+a.stepUpCode(t, managerUser)+`"}`); rec.Code != http.StatusConflict {
		t.Fatalf("release after reject = %d, want 409", rec.Code)
	}
	if rec := s.c.do(http.MethodGet, "/api/transfers/"+tr.TransferID, "", nil); !strings.Contains(rec.Body.String(), `"status":"rejected"`) {
		t.Fatalf("customer's view: %s", rec.Body.String())
	}
}

// Simultaneous decisions on one held transfer: exactly one wins, and a
// rejection can never land on a transfer that was released (money moved).
func TestSimultaneousDecisionsOnAHeldTransfer(t *testing.T) {
	a := newTestAPI(t)
	for range 3 {
		s := a.newSender(t)
		tr := a.heldTransfer(t, s)
		releaser, releaserUser := a.staffClient(t, "manager")
		code := a.stepUpCode(t, releaserUser)
		rejecters := make([]*client, 4)
		for i := range rejecters {
			rejecters[i], _ = a.staffClient(t, "manager")
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		codes := make([]int, len(rejecters)+1)
		wg.Add(len(codes))
		go func() {
			defer wg.Done()
			<-start
			codes[0] = releaser.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/release", `{"totp_code":"`+code+`"}`).Code
		}()
		for i, c := range rejecters {
			go func() {
				defer wg.Done()
				<-start
				codes[i+1] = c.json(http.MethodPost, "/api/staff/transfers/"+tr.TransferID+"/reject", `{"reason":"race"}`).Code
			}()
		}
		close(start)
		wg.Wait()
		wins := 0
		for _, c := range codes {
			if c == 200 {
				wins++
			} else if c != http.StatusConflict {
				t.Fatalf("decision = %d, want 200 or 409 (%v)", c, codes)
			}
		}
		var rows int
		_ = a.pool.QueryRow(context.Background(), "SELECT count(*) FROM ledger_entries WHERE transfer_id = $1", tr.TransferID).Scan(&rows)
		status := a.transferStatus(t, tr.TransferID)
		decisions := a.audited(t, "transfer_completed", tr.TransferID) + a.audited(t, "transfer_rejected", tr.TransferID)
		if wins != 1 || decisions != 1 || (status == "completed") != (codes[0] == 200) || (status == "completed") != (rows == 2) ||
			(status != "completed" && status != "rejected") {
			t.Fatalf("codes %v, status %s, %d ledger rows, %d decisions audited", codes, status, rows, decisions)
		}
	}
}
