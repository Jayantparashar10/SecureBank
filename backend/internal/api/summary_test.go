package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"securebank/internal/store"
)

// GET /staff/summary: support and managers; held transfers only for managers.
func TestStaffSummaryAccess(t *testing.T) {
	a := newTestAPI(t)
	for role, wantHeld := range map[string]bool{"support": false, "manager": true} {
		c, _ := a.staffClient(t, role)
		rec := c.do(http.MethodGet, "/api/staff/summary", "", nil)
		var got map[string]*int64
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got) != 3 || got["pending_kyc"] == nil || got["pending_requests"] == nil {
			t.Fatalf("%s summary = %d %s", role, rec.Code, rec.Body.String())
		}
		if (got["held_transfers"] != nil) != wantHeld {
			t.Fatalf("%s sees held_transfers = %v", role, got["held_transfers"])
		}
	}
	for _, role := range []string{"customer", "auditor"} {
		c := a.client(t)
		c.signIn(a.newUser(t, role, "active", role == "customer"))
		if rec := c.do(http.MethodGet, "/api/staff/summary", "", nil); rec.Code != http.StatusForbidden {
			t.Fatalf("%s summary = %d, want 403", role, rec.Code)
		}
	}
}

// The counts, inside one repeatable-read snapshot so other tests' writes
// can't move them: a live pending request counts; an expired-but-pending one
// and a decided one don't; KYC and held counts follow their queues.
func TestStaffSummaryCounts(t *testing.T) {
	a := newTestAPI(t)
	ctx := context.Background()
	target := a.newUser(t, "customer", "active", false)
	maker := a.newUser(t, "support", "active", false)
	checker := a.newUser(t, "manager", "active", false)
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := store.New(tx)
	before, err := q.StaffSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	insert := func(status string, expires time.Duration, checked bool) {
		var checkerID any
		var decided any
		if checked {
			checkerID, decided = checker.id, time.Now()
		}
		if _, err := tx.Exec(ctx, `INSERT INTO staff_requests (type, target_user_id, reason, status, maker_id, checker_id, decided_at, expires_at)
			VALUES ('reset_authenticator', $1, 'test', $2, $3, $4, $5, $6)`, target.id, status, maker.id, checkerID, decided, time.Now().Add(expires)); err != nil {
			t.Fatal(err)
		}
	}
	insert("pending", time.Hour, false)    // counts
	insert("pending", -time.Minute, false) // past expiry: no
	insert("rejected", time.Hour, true)    // decided: no
	after, err := q.StaffSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.PendingRequests != before.PendingRequests+1 {
		t.Fatalf("pending requests %d → %d, want +1", before.PendingRequests, after.PendingRequests)
	}
	var kyc, held int64
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM kyc_documents WHERE status = 'pending'),
		(SELECT count(*) FROM transfers WHERE kind = 'transfer' AND status = 'held')`).Scan(&kyc, &held); err != nil {
		t.Fatal(err)
	}
	if after.PendingKyc != kyc || after.HeldTransfers != held {
		t.Fatalf("summary %+v, queues kyc %d held %d", after, kyc, held)
	}
}
