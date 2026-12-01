package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"securebank/internal/platform/db"
	"securebank/internal/testdb"
)

// auditedFor lists the audit entries a request wrote: "action:reason:actor".
func (a *testAPI) auditedFor(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	rows, err := a.pool.Query(context.Background(), `SELECT action || ':' || COALESCE(details->>'reason', '') || ':' || COALESCE(actor_user_id::text, '')
	    FROM audit_log WHERE request_id = $1 ORDER BY seq`, rec.Header().Get("X-Request-ID"))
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
	return out
}

func TestRefusedRequestsAreSecurityEvents(t *testing.T) {
	a := newTestAPI(t)
	cust, _ := a.activeCustomer(t)
	c := a.client(t)
	c.signIn(cust)
	me := cust.id.String()
	expect := func(name string, rec *httptest.ResponseRecorder, status int, want ...string) {
		t.Helper()
		if got := a.auditedFor(t, rec); rec.Code != status || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: %d, audit %q; want %d, %q", name, rec.Code, got, status, want)
		}
	}
	expect("customer calls a staff route", c.do(http.MethodGet, "/api/staff/kyc", "", nil), http.StatusForbidden, "access_denied:forbidden:"+me)

	token := c.csrf
	c.csrf = "wrong"
	expect("write without the CSRF token", c.json(http.MethodPost, "/api/auth/session/keepalive", ""), http.StatusForbidden, "access_denied:csrf_failed:"+me)
	c.csrf = token

	c.header = http.Header{"Sec-Fetch-Site": {"cross-site"}}
	expect("cross-site write", c.json(http.MethodPost, "/api/auth/session/keepalive", ""), http.StatusForbidden, "access_denied:cross_origin:")
	c.header = nil

	// The old cookie after logout names a session that no longer exists.
	old := c.cookie
	if rec := c.json(http.MethodPost, "/api/auth/logout", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d", rec.Code)
	}
	c.cookie = old
	expect("old cookie after logout", c.do(http.MethodGet, "/api/accounts", "", nil), http.StatusUnauthorized, "access_denied:stale_session:")

	// A pre-2FA session on a customer route: the wrong level.
	pre := a.client(t)
	pre.passwordStep(cust)
	expect("pre-2FA session on a full route", pre.do(http.MethodGet, "/api/accounts", "", nil), http.StatusUnauthorized, "access_denied:wrong_level:"+me)

	// Not events: an anonymous visitor's 401, and a wrong password (that is login_failed).
	anon := a.client(t)
	expect("anonymous visitor", anon.do(http.MethodGet, "/api/auth/me", "", nil), http.StatusUnauthorized)
	expect("wrong password", anon.json(http.MethodPost, "/api/auth/login", `{"customer_id":"`+cust.customerID+`","password":"not the password at all"}`),
		http.StatusUnauthorized, "login_failed:bad_password:")

	// A full sign-in is a security event with its actor.
	in := a.client(t)
	in.passwordStep(cust)
	expect("sign-in", in.json(http.MethodPost, "/api/auth/login/totp", `{"code":"`+totpAt(t, cust.totpKey, time.Now().Add(30*time.Second))+`"}`),
		http.StatusOK, "login_succeeded::"+me)
}

type eventItem struct {
	Seq      int64   `json:"seq"`
	Actor    *string `json:"actor"`
	Category string  `json:"category"`
	Action   string  `json:"action"`
	Target   *struct{ Type, ID string }
	Details  map[string]string `json:"details"`
}

// eventsPage reads one page of an audit list.
func eventsPage(t *testing.T, c *client, path string) ([]eventItem, *string, int) {
	t.Helper()
	rec := c.do(http.MethodGet, path, "", nil)
	var page struct {
		Items      []eventItem `json:"items"`
		NextCursor *string     `json:"next_cursor"`
	}
	if rec.Code == 200 {
		decodeJSON(t, rec.Body.Bytes(), &page)
	}
	return page.Items, page.NextCursor, rec.Code
}

// ?reason= keeps only events whose details.reason matches (e.g. refusals by error code).
func TestSecurityEventsReasonFilter(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	if rec := s.c.do(http.MethodGet, "/api/staff/requests", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("customer on staff route = %d", rec.Code)
	}
	if rec := s.c.do(http.MethodGet, "/api/accounts/"+uuid.NewString(), "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown account = %d", rec.Code)
	}
	support, _ := a.staffClient(t, "support")
	for reason, route := range map[string]string{"forbidden": "GET /api/staff/requests", "not_found": "GET /api/accounts/{account_id}"} {
		items, _, code := eventsPage(t, support, "/api/staff/security-events?type=access_denied&reason="+reason+"&limit=50")
		found := false
		for _, it := range items {
			if it.Details["reason"] != reason {
				t.Fatalf("reason=%s let through %+v", reason, it)
			}
			found = found || (it.Actor != nil && *it.Actor == s.u.customerID && it.Target != nil && it.Target.ID == route)
		}
		if code != 200 || !found {
			t.Fatalf("reason=%s: %d, own refusal found %v", reason, code, found)
		}
	}
	if _, _, code := eventsPage(t, support, "/api/staff/security-events?reason=Not%20Found"); code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed reason = %d, want 422", code)
	}
	auditor, _ := a.staffClient(t, "auditor")
	if items, _, code := eventsPage(t, auditor, "/api/audit/logs?reason=not_found&limit=50"); code != 200 || len(items) == 0 {
		t.Fatalf("audit log reason filter = %d, %d items", code, len(items))
	}
}

func TestSecurityEventsAndAuditLog(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t)
	held := a.heldTransfer(t, s)
	denied := s.c.do(http.MethodGet, "/api/staff/requests", "", nil)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("customer on staff route = %d", denied.Code)
	}
	support, _ := a.staffClient(t, "support")
	auditor, _ := a.staffClient(t, "auditor")
	manager, _ := a.staffClient(t, "manager")

	// The newest security events: the denial is there, with the customer as actor.
	items, _, code := eventsPage(t, support, "/api/staff/security-events?type=access_denied&limit=50")
	found := false
	for _, it := range items {
		if it.Category != "security" || it.Action != "access_denied" {
			t.Fatalf("type filter let through %+v", it)
		}
		found = found || (it.Actor != nil && *it.Actor == s.u.customerID && it.Target != nil && it.Target.ID == "GET /api/staff/requests")
	}
	if code != 200 || !found {
		t.Fatalf("security events = %d, denial found %v", code, found)
	}
	// Fraud holds are security events too; ordinary transfer steps are not.
	items, _, _ = eventsPage(t, manager, "/api/staff/security-events?type=transfer_held&limit=50")
	if len(items) == 0 || items[0].Action != "transfer_held" {
		t.Fatalf("held transfers in security events: %+v", items)
	}
	heldSeen := false
	for _, it := range items {
		heldSeen = heldSeen || (it.Target != nil && it.Target.ID == held.TransferID)
	}
	if items, _, _ := eventsPage(t, support, "/api/staff/security-events?type=transfer_awaiting_pin"); !heldSeen || len(items) != 0 {
		t.Fatalf("held seen %v; non-security events listed: %+v", heldSeen, items)
	}
	all, _, _ := eventsPage(t, auditor, "/api/staff/security-events?limit=50")
	for _, it := range all {
		if it.Category != "security" && it.Action != "transfer_held" {
			t.Fatalf("security events list %+v", it)
		}
	}

	// The auditor's full log has everything, newest first, one per page with a cursor.
	if logs, _, code := eventsPage(t, auditor, "/api/audit/logs?action=transfer_awaiting_pin"); code != 200 || len(logs) == 0 || logs[0].Category != "money" {
		t.Fatalf("audit logs = %d %+v", code, logs)
	}
	logs, next, _ := eventsPage(t, auditor, "/api/audit/logs?action=login_succeeded&limit=1") // this test signed in four times
	if len(logs) != 1 || next == nil {
		t.Fatalf("first page %+v next %v", logs, next)
	}
	older, _, _ := eventsPage(t, auditor, "/api/audit/logs?action=login_succeeded&limit=1&cursor="+*next)
	if len(older) != 1 || older[0].Seq >= logs[0].Seq {
		t.Fatalf("second page %+v after seq %d", older, logs[0].Seq)
	}
	today := time.Now().In(time.FixedZone("IST", 5*3600+1800)).Format("2006-01-02")
	tomorrow := time.Now().In(time.FixedZone("IST", 5*3600+1800)).AddDate(0, 0, 1).Format("2006-01-02")
	if got, _, _ := eventsPage(t, auditor, "/api/audit/logs?from="+today+"&to="+today+"&limit=1"); len(got) != 1 {
		t.Fatalf("today's log: %+v", got)
	}
	if got, _, _ := eventsPage(t, auditor, "/api/audit/logs?from="+tomorrow); len(got) != 0 {
		t.Fatalf("tomorrow's log: %+v", got)
	}

	// Access and input checks.
	for name, c := range map[string]struct {
		client *client
		path   string
		want   int
	}{
		"customer, security events": {s.c, "/api/staff/security-events", http.StatusForbidden},
		"support, audit log":        {support, "/api/audit/logs", http.StatusForbidden},
		"manager, audit log":        {manager, "/api/audit/logs", http.StatusForbidden},
		"bad type":                  {support, "/api/staff/security-events?type=DROP%20TABLE", http.StatusUnprocessableEntity},
		"bad date":                  {auditor, "/api/audit/logs?from=29-11-2026", http.StatusUnprocessableEntity},
		"to before from":            {auditor, "/api/audit/logs?from=" + tomorrow + "&to=" + today, http.StatusUnprocessableEntity},
		"bad cursor":                {auditor, "/api/audit/logs?cursor=xyz", http.StatusUnprocessableEntity},
	} {
		if _, _, got := eventsPage(t, c.client, c.path); got != c.want {
			t.Errorf("%s = %d, want %d", name, got, c.want)
		}
	}
}

type verifyResult struct {
	Valid    bool   `json:"valid"`
	Checked  int64  `json:"checked"`
	BrokenAt *int64 `json:"broken_at_seq"`
}

func verify(t *testing.T, c *client) verifyResult {
	t.Helper()
	rec := c.json(http.MethodPost, "/api/audit/verify", "")
	var v verifyResult
	if rec.Code != 200 {
		t.Fatalf("verify = %d %s", rec.Code, rec.Body.String())
	}
	decodeJSON(t, rec.Body.Bytes(), &v)
	return v
}

// Editing one row directly in the database (as sb_migrator) makes verify
// report exactly that row.
func TestVerifyReportsTheEditedRow(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	auditor, _ := a.staffClient(t, "auditor")
	if v := verify(t, auditor); !v.Valid || v.Checked == 0 || v.BrokenAt != nil {
		t.Fatalf("before: %+v", v)
	}
	cust, _ := a.activeCustomer(t)
	c := a.client(t)
	c.signIn(cust)
	if rec := c.json(http.MethodPost, "/api/audit/verify", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("customer verify = %d, want 403", rec.Code)
	}
	// The row to edit: that refusal's own audit entry.
	var seq int64
	if err := a.pool.QueryRow(ctx, "SELECT max(seq) FROM audit_log WHERE action = 'access_denied' AND actor_user_id = $1", cust.id).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	migrator, err := db.Open(ctx, testdb.URL(t, testdb.MigratorEnv))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(migrator.Close)
	var original string
	_ = migrator.QueryRow(ctx, "SELECT details::text FROM audit_log WHERE seq = $1", seq).Scan(&original)
	restore := func() {
		if _, err := migrator.Exec(ctx, "UPDATE audit_log SET details = $2::jsonb WHERE seq = $1", seq, original); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(restore) // the shared test database must verify again, whatever happens here
	if _, err := migrator.Exec(ctx, `UPDATE audit_log SET details = details || '{"reason":"nothing to see"}' WHERE seq = $1`, seq); err != nil {
		t.Fatal(err)
	}
	if v := verify(t, auditor); v.Valid || v.BrokenAt == nil || *v.BrokenAt != seq {
		t.Fatalf("after editing seq %d: %+v", seq, v)
	}
	restore()
	if v := verify(t, auditor); !v.Valid {
		t.Fatalf("after restoring: %+v", v)
	}
}

// The cron route needs the bearer; every refusal is a security event.
// (The right bearer is tested in internal/cron, on a database of its own: a
// run here would clean the shared test database under other packages' tests.)
func TestCronNeedsTheBearer(t *testing.T) {
	a := newTestAPI(t)
	for name, header := range map[string]string{
		"no header":          "",
		"wrong secret":       "Bearer CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=",
		"secret plus a byte": "Bearer " + harnessCronSecret + "x",
		"no scheme":          harnessCronSecret,
		"basic scheme":       "Basic " + harnessCronSecret,
	} {
		c := a.client(t)
		if header != "" {
			c.header = http.Header{"Authorization": {header}}
		}
		rec := c.do(http.MethodGet, "/api/internal/cron/cleanup", "", nil)
		if got := a.auditedFor(t, rec); rec.Code != http.StatusUnauthorized || strings.Join(got, "|") != "access_denied:bad_cron_secret:" ||
			!strings.Contains(rec.Body.String(), `"code":"unauthenticated"`) {
			t.Errorf("%s: %d %s, audit %q; want 401 unauthenticated, one bad_cron_secret event", name, rec.Code, rec.Body, got)
		}
	}
}

// Every refusal on a matched route is a security event, with the names
// (never the values) of invalid fields; a rate-limit refusal only once a window.
func TestEvery4xxIsASecurityEvent(t *testing.T) {
	a := newTestAPI(t)
	cust, _ := a.activeCustomer(t)
	c := a.client(t)
	c.signIn(cust)
	me := cust.id.String()
	expect := func(name string, rec *httptest.ResponseRecorder, status int, want ...string) {
		t.Helper()
		if got := a.auditedFor(t, rec); rec.Code != status || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: %d, audit %q; want %d, %q", name, rec.Code, got, status, want)
		}
	}
	expect("extra JSON field", c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"x","role":"manager"}`),
		http.StatusBadRequest, "access_denied:bad_request:"+me)
	expect("another account's ID", c.do(http.MethodGet, "/api/accounts/"+uuid.NewString(), "", nil), http.StatusNotFound, "access_denied:not_found:"+me)
	expect("SQL in a field", c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"' OR '1'='1"}`),
		http.StatusUnprocessableEntity, "access_denied:validation_failed:"+me)
	anon := a.client(t)
	expect("anonymous bad sign-in ID", anon.json(http.MethodPost, "/api/auth/login", `{"customer_id":"'; DROP TABLE accounts; --","password":"x"}`),
		http.StatusUnprocessableEntity, "access_denied:validation_failed:")

	// A wrong authenticator code at sign-in is a login event, not also a refused request.
	pre := a.client(t)
	pre.passwordStep(cust)
	expect("pre-2FA wrong authenticator code", pre.json(http.MethodPost, "/api/auth/login/totp", `{"code":"000000"}`),
		http.StatusUnprocessableEntity, "login_failed:bad_totp:")

	// Field names are recorded, never what was typed.
	rec := c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"<script>alert(1)</script>"}`)
	var details string
	if err := a.pool.QueryRow(context.Background(), "SELECT details::text FROM audit_log WHERE request_id = $1", rec.Header().Get("X-Request-ID")).Scan(&details); err != nil ||
		!strings.Contains(details, `"fields": "handle_or_account"`) || strings.Contains(details, "script") {
		t.Errorf("422 details = %s (%v); want the field name and not its value", details, err)
	}

	// 10 lookups an hour: the 11th is refused and recorded, the 12th refused quietly.
	var last *httptest.ResponseRecorder
	for i := range 11 {
		last = c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"nobody`+strconv.Itoa(1000+i)+`@securebank"}`)
	}
	expect("11th lookup", last, http.StatusTooManyRequests, "access_denied:rate_limited:"+me)
	expect("12th lookup", c.json(http.MethodPost, "/api/payees/lookup", `{"handle_or_account":"nobody2000@securebank"}`), http.StatusTooManyRequests)
}

// Cross-origin and CSRF refusals are audited, so they count towards the
// global per-IP limit: a flood of them stops at 300 a minute, and only the
// window's first 429 is recorded.
func TestRefusalFloodsAreRateLimited(t *testing.T) {
	a := newTestAPI(t)
	if s := time.Now().UTC().Second(); s >= 45 { // stay inside one fixed UTC minute
		time.Sleep(time.Duration(61-s) * time.Second)
	}
	c := a.client(t) // 1 request (the CSRF token)
	c.header = http.Header{"Sec-Fetch-Site": {"cross-site"}}
	codes := map[int]int{}
	for range 305 {
		codes[c.json(http.MethodPost, "/api/auth/session/keepalive", "").Code]++
	}
	c.header, c.csrf = nil, "wrong"
	codes[c.json(http.MethodPost, "/api/auth/session/keepalive", "").Code]++ // CSRF refusal, also over the limit
	if codes[http.StatusForbidden] != 299 || codes[http.StatusTooManyRequests] != 7 {
		t.Fatalf("306 refused writes after 1 request: %v, want 299 × 403 then 429s", codes)
	}
	var reasons []string
	rows, err := a.pool.Query(context.Background(), `SELECT details->>'reason' FROM audit_log WHERE ip = $1 AND action = 'access_denied'`, c.ip)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	limited := 0
	for rows.Next() {
		var r string
		_ = rows.Scan(&r)
		reasons = append(reasons, r)
		if r == "rate_limited" {
			limited++
		}
	}
	if len(reasons) != 300 || limited != 1 {
		t.Errorf("%d audit rows (%d rate_limited), want 299 cross_origin + 1 rate_limited", len(reasons), limited)
	}
}

// A write without the CSRF token is refused before its handler runs. It needs
// the database: the global rate limit, a database counter, runs first.
func TestSessionRoutesRequireCSRF(t *testing.T) {
	a := newTestAPI(t)
	for _, path := range []string{"/api/auth/logout", "/api/auth/session/keepalive", "/api/auth/register", "/api/onboarding/email/verify"} {
		c := a.client(t)
		c.csrf = ""
		if rec := c.json(http.MethodPost, path, "{}"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "csrf_failed") {
			t.Errorf("POST %s without a token = %d %s, want 403 csrf_failed", path, rec.Code, rec.Body.String())
		}
	}
}
