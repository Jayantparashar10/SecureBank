package api

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"securebank/internal/audit"
	"securebank/internal/platform/db"
	"securebank/internal/session"
	"securebank/internal/testdb"
)

// A client that hangs up cancels its request's context; the refusal is
// still recorded.
func TestRefusalIsRecordedAfterTheClientHangsUp(t *testing.T) {
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	record := Deps{Audit: audit.NewHandler(pool, session.New(pool), testdb.AuditKey)}.recorder()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	target := "GET /hung-up/" + uuid.NewString()
	e := audit.New(ctx, uuid.Nil, "", audit.Security, "access_denied")
	e.TargetType, e.TargetID = "route", target
	record(ctx, e)
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE target_id = $1", target).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d rows (%v), want the refusal recorded", n, err)
	}
}
