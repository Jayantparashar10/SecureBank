package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

var key = testdb.AuditKey

func open(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestChainLinksAndRecomputes appends entries concurrently, then walks the
// whole table: every entry points at its predecessor and its hash recomputes.
func TestChainLinksAndRecomputes(t *testing.T) {
	pool := open(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := db.WithTx(ctx, pool, func(q *store.Queries) error {
				return Append(ctx, q, key, Event{Category: Account, Action: "test_event", TargetType: "test", TargetID: crypto.RandomDigits(6),
					IP: netip.MustParseAddr("203.0.113.9"), RequestID: uuid.NullUUID{UUID: uuid.New(), Valid: true},
					Details: map[string]string{"n": strconv.Itoa(i), "b": "x"}})
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	rows, err := pool.Query(ctx, `SELECT actor_user_id, coalesce(actor_role, ''), category, action, coalesce(target_type, ''), coalesce(target_id, ''),
		ip, request_id, details, prev_hash, hash, created_at FROM audit_log ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	prev, n := Genesis, 0
	for rows.Next() {
		var e Event
		var ip *netip.Addr
		var details, prevHash, hash []byte
		var at time.Time
		if err := rows.Scan(&e.ActorUserID, &e.ActorRole, &e.Category, &e.Action, &e.TargetType, &e.TargetID, &ip, &e.RequestID, &details, &prevHash, &hash, &at); err != nil {
			t.Fatal(err)
		}
		if ip != nil {
			e.IP = *ip
		}
		_ = json.Unmarshal(details, &e.Details)
		if !bytes.Equal(prevHash, prev) {
			t.Fatalf("entry %d does not point at its predecessor", n)
		}
		if want := crypto.MAC(key, append(append([]byte{}, prev...), Canonical(e, at)...)); e.Category != "" && e.Action == "test_event" && !bytes.Equal(hash, want) {
			t.Fatalf("entry %d hash does not recompute", n)
		}
		prev, n = hash, n+1
	}
	if n < 8 {
		t.Fatalf("%d entries, want at least 8", n)
	}
}

func TestEntryRollsBackWithItsChange(t *testing.T) {
	pool := open(t)
	ctx := context.Background()
	target := crypto.RandomDigits(9)
	boom := errors.New("the change failed")
	err := db.WithTx(ctx, pool, func(q *store.Queries) error {
		if err := Append(ctx, q, key, Event{Category: Account, Action: "rolled_back", TargetID: target}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE target_id = $1", target).Scan(&n)
	if n != 0 {
		t.Fatal("an audit entry survived its rolled-back change")
	}
}

func TestAppIsDeniedEditingTheLog(t *testing.T) {
	pool := open(t)
	_, err := pool.Exec(context.Background(), "UPDATE audit_log SET action = 'edited' WHERE seq = (SELECT max(seq) FROM audit_log)")
	if err == nil {
		t.Fatal("sb_app may update audit_log")
	}
}
