package cron

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/store"
	"securebank/internal/testdb"
	"securebank/internal/transfers"
)

// These tests run on securebank_cron_test, a database of their own, so the
// cleanup sees only their rows and nothing else writes between two runs.
// They don't call t.Parallel for the same reason.

func newService(t *testing.T) (*Service, *pgxpool.Pool) {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.CronAppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s := New(pool, testdb.AuditKey, transfers.New(transfers.Deps{Pool: pool, AuditKey: testdb.AuditKey}))
	// Start from a clean database: whatever earlier runs left has gone stale since.
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, pool
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// customer inserts an active customer with a savings account and returns both IDs.
func customer(t *testing.T, pool *pgxpool.Pool) (userID, accountID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	if err := pool.QueryRow(ctx, `INSERT INTO users (customer_id, role, full_name, email, mobile, password_hash, status)
	    VALUES ($1, 'customer', 'Cron Test', $2, '9876543210', 'x', 'active') RETURNING id`,
		testdb.CustomerID(t, pool), "cron-"+crypto.RandomDigits(12)+"@example.com").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	// A 12-digit handle: NewHandle's 4 digits collide as runs accumulate here.
	if err := pool.QueryRow(ctx, `INSERT INTO accounts (user_id, account_number, handle, type) VALUES ($1, $2, $3, 'savings') RETURNING id`,
		userID, crypto.RandomDigits(12), "cron"+crypto.RandomDigits(12)+"@securebank").Scan(&accountID); err != nil {
		t.Fatal(err)
	}
	return userID, accountID
}

// snapshot is everything the cleanup could change.
func snapshot(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var s string
	if err := pool.QueryRow(context.Background(), `SELECT concat_ws(' ',
	    (SELECT count(*) FROM sessions), (SELECT count(*) FROM user_sessions), (SELECT count(*) FROM otp_challenges),
	    (SELECT count(*) FROM payee_lookups), (SELECT count(*) FROM rate_limits), (SELECT max(seq) FROM audit_log),
	    (SELECT string_agg(id::text || status, ',' ORDER BY id) FROM transfers),
	    (SELECT string_agg(id::text || status, ',' ORDER BY id) FROM staff_requests))`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCleanupRemovesOnlyStaleRowsAndASecondRunChangesNothing(t *testing.T) {
	s, pool := newService(t)
	ctx := context.Background()
	alice, aliceAcct := customer(t, pool)
	bob, bobAcct := customer(t, pool)
	var payee uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO payees (owner_user_id, payee_account_id, nickname, status, active_at)
	    VALUES ($1, $2, 'Bob', 'active', now() - interval '1 day') RETURNING id`, alice, bobAcct).Scan(&payee); err != nil {
		t.Fatal(err)
	}
	transfer := func(status, expiresIn string) uuid.UUID {
		var id uuid.UUID
		if err := pool.QueryRow(ctx, `INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by,
		        amount_paise, status, idempotency_key, expires_at)
		    VALUES ($1, 'transfer', $2, $3, $4, $5, 12345, $6, $7, now() + $8::interval) RETURNING id`,
			accounts.NewReference(), aliceAcct, bobAcct, payee, alice, status, uuid.New(), expiresIn).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	staleOTP, stalePIN := transfer("awaiting_otp", "-1 minute"), transfer("awaiting_pin", "-1 hour")
	freshPIN, cancelled := transfer("awaiting_pin", "5 minutes"), transfer("cancelled", "-1 hour")

	request := func(status, expiresIn string) uuid.UUID {
		var id uuid.UUID
		checker, decided := any(nil), any(nil)
		if status != "pending" {
			checker, decided = alice, time.Now()
		}
		if err := pool.QueryRow(ctx, `INSERT INTO staff_requests (type, target_user_id, target_account_id, reason, status, maker_id, checker_id, decided_at, expires_at)
		    VALUES ('freeze_account', $1, $2, 'test', $3, $4, $5, $6::timestamptz, now() + $7::interval) RETURNING id`,
			alice, aliceAcct, status, bob, checker, decided, expiresIn).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	staleRequest, freshRequest, rejected := request("pending", "-1 minute"), request("pending", "1 hour"), request("rejected", "-1 hour")

	live, gone := "live-"+crypto.RandomDigits(10), "gone-"+crypto.RandomDigits(10)
	exec(t, pool, `INSERT INTO sessions (token, data, expiry) VALUES ($1, '\x00', now() + interval '5 minutes'), ($2, '\x00', now() - interval '1 second')`, live, gone)
	mapping := func(token, age string) {
		exec(t, pool, `INSERT INTO user_sessions (user_id, token, ip, created_at) VALUES ($1, $2, '203.0.113.7', now() - $3::interval)`, alice, token, age)
	}
	mapping(live, "2 hours")                              // its session is live: kept
	mapping(gone, "2 hours")                              // its session expired: deleted with it
	mapping("orphan-"+crypto.RandomDigits(10), "2 hours") // no session: deleted
	mapping("new-"+crypto.RandomDigits(10), "0")          // its session isn't saved yet: kept

	code := func(createdAgo, expiresIn string) {
		exec(t, pool, `INSERT INTO otp_challenges (user_id, purpose, context_hash, code_hash, expires_at, created_at)
		    VALUES ($1, 'transfer', '\x01', '\x02', now() + $2::interval, now() - $3::interval)`, alice, expiresIn, createdAgo)
	}
	code("2 hours", "-115 minutes")   // expired, outside the rolling hour: deleted
	code("30 minutes", "-25 minutes") // expired, but still counts towards 5 an hour: kept
	code("0", "5 minutes")            // live: kept

	exec(t, pool, `INSERT INTO payee_lookups (user_id, account_id, token_hash, expires_at)
	    VALUES ($1, $2, $3, now() - interval '1 second'), ($1, $2, $4, now() + interval '9 minutes')`,
		alice, bobAcct, crypto.RandomBytes(32), crypto.RandomBytes(32))

	key := "cron_test:" + crypto.RandomDigits(10)
	window := func(ago string) {
		exec(t, pool, `INSERT INTO rate_limits (key, window_start, count) VALUES ($1, now() - $2::interval, 1)`, key, ago)
	}
	window("2 hours")    // ended under every policy: deleted
	window("61 minutes") // ended: deleted
	window("59 minutes") // an hour-long window still running: kept
	window("0")

	// Leave nothing that goes stale later and changes another test's counts.
	t.Cleanup(func() {
		for _, sql := range []string{"DELETE FROM user_sessions WHERE user_id = $1", "DELETE FROM otp_challenges WHERE user_id = $1",
			"DELETE FROM payee_lookups WHERE user_id = $1", "DELETE FROM transfers WHERE initiated_by = $1 AND status = 'awaiting_pin'",
			"UPDATE staff_requests SET status = 'expired' WHERE target_user_id = $1 AND status = 'pending'"} {
			exec(t, pool, sql, alice)
		}
		exec(t, pool, "DELETE FROM rate_limits WHERE key = $1", key)
		exec(t, pool, "DELETE FROM sessions WHERE token = $1", live)
	})

	first, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := Result{Expired: Expired{Transfers: 2, StaffRequests: 1},
		Deleted:          Deleted{Sessions: 1, UserSessions: 2, OTPChallenges: 1, PayeeLookups: 1, RateLimits: 2},
		ReconciliationOK: true}
	if first != want {
		t.Fatalf("first run = %+v\nwant        %+v", first, want)
	}

	status := func(table string, id uuid.UUID) string {
		var s string
		if err := pool.QueryRow(ctx, "SELECT status FROM "+table+" WHERE id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for id, want := range map[uuid.UUID]string{staleOTP: "expired", stalePIN: "expired", freshPIN: "awaiting_pin", cancelled: "cancelled"} {
		if got := status("transfers", id); got != want {
			t.Errorf("transfer %s = %s, want %s", id, got, want)
		}
	}
	for id, want := range map[uuid.UUID]string{staleRequest: "expired", freshRequest: "pending", rejected: "rejected"} {
		if got := status("staff_requests", id); got != want {
			t.Errorf("staff request %s = %s, want %s", id, got, want)
		}
	}
	var kept int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_sessions WHERE user_id = $1)
	        + (SELECT count(*) FROM otp_challenges WHERE user_id = $1) + (SELECT count(*) FROM payee_lookups WHERE user_id = $1)
	        + (SELECT count(*) FROM rate_limits WHERE key = $2) + (SELECT count(*) FROM sessions WHERE token = $3)`,
		alice, key, live).Scan(&kept); err != nil || kept != 2+2+1+2+1 {
		t.Errorf("rows kept = %d (%v), want 8", kept, err)
	}

	// Each expired transfer has its audit entry, by the cron, and the chain still verifies.
	var audited int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'transfer_expired' AND actor_user_id IS NULL
	    AND actor_role = 'cron' AND target_id = ANY($1)`, []string{staleOTP.String(), stalePIN.String()}).Scan(&audited); err != nil || audited != 2 {
		t.Errorf("transfer_expired entries by the cron = %d (%v), want 2", audited, err)
	}
	if res, err := audit.Verify(ctx, store.New(pool), testdb.AuditKey); err != nil || !res.Valid {
		t.Errorf("audit chain: %+v, %v", res, err)
	}

	// A second run changes nothing.
	before := snapshot(t, pool)
	second, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second != (Result{ReconciliationOK: true}) {
		t.Errorf("second run = %+v, want nothing", second)
	}
	if after := snapshot(t, pool); after != before {
		t.Errorf("second run changed the database:\n%s\n%s", before, after)
	}
}

func TestCleanupRecordsALedgerMismatch(t *testing.T) {
	s, pool := newService(t)
	ctx := context.Background()
	_, acct := customer(t, pool)
	exec(t, pool, "UPDATE accounts SET balance_paise = 100 WHERE id = $1", acct) // no ledger rows behind it
	t.Cleanup(func() { exec(t, pool, "UPDATE accounts SET balance_paise = 0 WHERE id = $1", acct) })

	before := snapshot(t, pool)
	res, err := s.Run(ctx)
	if err != nil || res.ReconciliationOK {
		t.Fatalf("run = %+v, %v; want reconciliation_ok false", res, err)
	}
	var details string
	if err := pool.QueryRow(ctx, `SELECT details::text FROM audit_log WHERE action = 'ledger_mismatch' AND category = 'security'
	    AND actor_role = 'cron' ORDER BY seq DESC LIMIT 1`).Scan(&details); err != nil || details != `{"accounts": "1", "transfers": "0"}` {
		t.Errorf("ledger_mismatch details = %s (%v)", details, err)
	}
	if after := snapshot(t, pool); after == before {
		t.Error("the mismatch was not recorded")
	}
}

func TestEndpointNeedsTheBearer(t *testing.T) {
	s, _ := newService(t)
	const secret = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
	denied := 0
	r := chi.NewRouter()
	NewHandler(s, secret, func(*http.Request) { denied++ }).Routes(r)
	call := func(auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/internal/cron/cleanup", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	for _, auth := range []string{"", "Bearer", "Bearer ", "Bearer " + secret[:len(secret)-1], "Bearer " + secret + " ", "bearer " + secret, secret} {
		if rec := call(auth); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"code":"unauthenticated"`) {
			t.Errorf("Authorization %q: %d %s, want 401", auth, rec.Code, rec.Body)
		}
	}
	if denied != 7 {
		t.Errorf("onDeny called %d times, want 7", denied)
	}

	rec := call("Bearer " + secret)
	var body map[string]json.RawMessage
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
		t.Fatalf("right bearer: %d %s", rec.Code, rec.Body)
	}
	want := `{"expired":{"transfers":0,"staff_requests":0},"deleted":{"sessions":0,"user_sessions":0,"otp_challenges":0,"payee_lookups":0,"rate_limits":0},"reconciliation_ok":true}`
	if got := strings.TrimSpace(rec.Body.String()); got != want {
		t.Errorf("body = %s\nwant   %s", got, want)
	}
	if denied != 7 {
		t.Error("the right bearer was reported as denied")
	}
}
