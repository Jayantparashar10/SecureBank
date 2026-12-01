package api

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"securebank/internal/accounts"
)

// sendNow runs one transfer through PIN and code to the confirm response.
func (a *testAPI) sendNow(t *testing.T, s sender, amount, remark string) (created, string) {
	t.Helper()
	a.ageOTPs(t, s.u)
	_, tr := s.create(uuid.NewString(), s.body(amount, remark))
	_, ch := s.pin(tr.TransferID, "135790")
	return tr, s.confirm(tr.TransferID, ch.ChallengeID, a.transferCode(t, s.u, tr.Reference)).Body.String()
}

type txItem struct {
	ID                 string  `json:"id"`
	Reference          string  `json:"reference"`
	Direction          string  `json:"direction"`
	Amount             string  `json:"amount"`
	CounterpartyMasked string  `json:"counterparty_masked"`
	Remark             string  `json:"remark"`
	Status             string  `json:"status"`
	CreatedAt          string  `json:"created_at"`
	BalanceAfter       *string `json:"balance_after"`
}

// transactions pages through the account's list with the given page size.
func transactions(t *testing.T, c *client, acct, query string, limit int) []txItem {
	t.Helper()
	var all []txItem
	cursor := ""
	for range 100 {
		rec := c.do(http.MethodGet, "/api/accounts/"+acct+"/transactions?limit="+strconv.Itoa(limit)+"&cursor="+cursor+query, "", nil)
		if rec.Code != 200 {
			t.Fatalf("transactions = %d %s", rec.Code, rec.Body.String())
		}
		var page struct {
			Items      []txItem `json:"items"`
			NextCursor *string  `json:"next_cursor"`
		}
		decodeJSON(t, rec.Body.Bytes(), &page)
		all = append(all, page.Items...)
		if page.NextCursor == nil {
			return all
		}
		cursor = *page.NextCursor
	}
	t.Fatal("transactions never end")
	return nil
}

const evilRemark = `=HYPERLINK(\"http://evil\")`

func TestStatementShowsBothSidesOfATransfer(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	tr, res := a.sendNow(t, s, "1500", evilRemark)
	if !strings.Contains(res, `"completed"`) {
		t.Fatalf("transfer: %s", res)
	}
	held := a.heldTransfer(t, s)                                                                // ₹6,000 just after a new-device sign-in
	if rec, _ := s.create(uuid.NewString(), s.body("50", "")); rec.Code != http.StatusCreated { // a draft, never shown
		t.Fatalf("draft = %d", rec.Code)
	}

	// Accounts: masked in the list, full number only on the account itself.
	rec := s.c.do(http.MethodGet, "/api/accounts", "", nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), s.from.AccountNumber) ||
		rec.Body.String() != `[{"id":"`+s.from.ID.String()+`","type":"savings","masked_number":"`+accounts.Mask(s.from.AccountNumber)+
			`","handle":"`+s.from.Handle.String+`","balance":"8500.00","status":"active"}]`+"\n" {
		t.Fatalf("accounts = %d %s", rec.Code, rec.Body.String())
	}
	if rec := s.c.do(http.MethodGet, "/api/accounts/"+s.from.ID.String(), "", nil); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"account_number":"`+s.from.AccountNumber+`"`) {
		t.Fatalf("account = %d %s", rec.Code, rec.Body.String())
	}

	payer := transactions(t, s.c, s.from.ID.String(), "", 50)
	if len(payer) != 3 {
		t.Fatalf("payer sees %d transactions: %+v", len(payer), payer)
	}
	h, d, w := payer[0], payer[1], payer[2]
	if h.Reference != held.Reference || h.Status != "held" || h.Direction != "debit" || h.Amount != "6000.00" || h.BalanceAfter != nil {
		t.Errorf("held line %+v", h)
	}
	if d.Reference != tr.Reference || d.Direction != "debit" || d.Amount != "1500.00" || d.CounterpartyMasked != "K**** Rao" ||
		d.Remark != `=HYPERLINK("http://evil")` || d.Status != "completed" || d.BalanceAfter == nil || *d.BalanceAfter != "8500.00" {
		t.Errorf("debit line %+v", d)
	}
	if w.Direction != "credit" || w.Amount != "10000.00" || w.CounterpartyMasked != "SecureBank" || w.BalanceAfter == nil || *w.BalanceAfter != "10000.00" {
		t.Errorf("welcome credit line %+v", w)
	}
	if paged := transactions(t, s.c, s.from.ID.String(), "", 1); len(paged) != 3 || paged[0].ID != h.ID || paged[2].ID != w.ID {
		t.Errorf("one per page: %+v", paged)
	}

	// The receiver sees the money that arrived, not the payer's held transfer.
	receiver := a.client(t)
	receiver.signIn(s.toUser)
	got := transactions(t, receiver, s.to.ID.String(), "", 50)
	if len(got) != 2 || got[0].Reference != tr.Reference || got[0].Direction != "credit" || got[0].CounterpartyMasked != "K**** Rao" ||
		got[0].BalanceAfter == nil || *got[0].BalanceAfter != "11500.00" {
		t.Fatalf("receiver sees %+v", got)
	}

	// Another customer's account ID returns 404.
	for _, path := range []string{"", "/transactions", "/statement.csv"} {
		if rec := s.c.do(http.MethodGet, "/api/accounts/"+s.to.ID.String()+path, "", nil); rec.Code != http.StatusNotFound {
			t.Errorf("another customer's account%s = %d, want 404", path, rec.Code)
		}
		if rec := s.c.do(http.MethodGet, "/api/accounts/not-a-uuid"+path, "", nil); rec.Code != http.StatusNotFound {
			t.Errorf("malformed account ID%s = %d, want 404", path, rec.Code)
		}
	}
	// Staff can't use the customer routes.
	support, _ := a.staffClient(t, "support")
	if rec := support.do(http.MethodGet, "/api/accounts/"+s.from.ID.String()+"/transactions", "", nil); rec.Code != http.StatusForbidden {
		t.Errorf("staff reading transactions = %d, want 403", rec.Code)
	}
}

func TestStatementDateRange(t *testing.T) {
	a := newTestAPI(t)
	c, _, acct := a.payer(t)
	ist := time.FixedZone("IST", 5*3600+1800)
	today := time.Now().In(ist)
	day := func(d time.Time) string { return d.Format("2006-01-02") }
	if got := transactions(t, c, acct.ID.String(), "&from="+day(today)+"&to="+day(today), 50); len(got) != 1 {
		t.Fatalf("today: %d items", len(got))
	}
	if got := transactions(t, c, acct.ID.String(), "&from="+day(today.AddDate(0, 0, 1))+"&to="+day(today.AddDate(0, 0, 2)), 50); len(got) != 0 {
		t.Fatalf("tomorrow: %d items", len(got))
	}
	if got := transactions(t, c, acct.ID.String(), "&from="+day(today.AddDate(-1, 0, 1))+"&to="+day(today), 50); len(got) != 1 {
		t.Fatalf("exactly a year: %d items", len(got))
	}
	for name, q := range map[string]string{
		"more than a year": "&from=" + day(today.AddDate(-1, 0, 0)) + "&to=" + day(today),
		"to before from":   "&from=" + day(today) + "&to=" + day(today.AddDate(0, 0, -1)),
		"not a date":       "&from=29-11-2026",
		"a timestamp":      "&to=" + today.Format(time.RFC3339),
	} {
		for _, path := range []string{"/transactions?", "/statement.csv?"} {
			if rec := c.do(http.MethodGet, "/api/accounts/"+acct.ID.String()+path+q, "", nil); rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("%s (%s) = %d, want 422", name, path, rec.Code)
			}
		}
	}
}

// A formula in a remark is exported with a leading '.
func TestStatementCSVBlocksFormulaInjection(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	tr, _ := a.sendNow(t, s, "1500", evilRemark)
	rec := s.c.do(http.MethodGet, "/api/accounts/"+s.from.ID.String()+"/statement.csv", "", nil)
	last4 := s.from.AccountNumber[8:]
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
		!strings.HasPrefix(rec.Header().Get("Content-Disposition"), `attachment; filename="statement-`+last4+"-") ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("statement = %d %v", rec.Code, rec.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("csv: %v %q", err, rec.Body.String())
	}
	if strings.Join(rows[0], "|") != "Date (IST)|Reference|Type|Amount (INR)|Counterparty|Remark|Status|Balance after (INR)" {
		t.Fatalf("header %q", rows[0])
	}
	if r := rows[1]; r[1] != tr.Reference || r[2] != "Debit" || r[3] != "1500.00" || r[4] != "K**** Rao" ||
		r[5] != `'=HYPERLINK("http://evil")` || r[6] != "completed" || r[7] != "8500.00" {
		t.Fatalf("transfer row %q", r)
	}
	if r := rows[2]; r[2] != "Credit" || r[3] != "10000.00" || r[4] != "SecureBank" {
		t.Fatalf("welcome credit row %q", r)
	}
	if strings.Contains(rec.Body.String(), s.from.AccountNumber) {
		t.Fatal("statement contains the full account number")
	}
}
