package audit

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"securebank/internal/platform/crypto"
	"securebank/internal/store"
)

// chain builds n stored rows the way Append writes them.
func chain(n int) []store.AuditChainPageRow {
	prev := Genesis
	rows := make([]store.AuditChainPageRow, n)
	at := time.Date(2026, 11, 29, 6, 0, 0, 123000, time.UTC)
	ip := netip.MustParseAddr("203.0.113.9")
	for i := range rows {
		e := Event{ActorUserID: uuid.NullUUID{UUID: uuid.New(), Valid: true}, ActorRole: "customer", Category: Account, Action: "test_event",
			TargetType: "user", TargetID: "x", IP: ip, Details: map[string]string{"n": string(rune('a' + i))}}
		at = at.Add(time.Second)
		hash := crypto.MAC(key, append(append([]byte{}, prev...), Canonical(e, at)...))
		rows[i] = store.AuditChainPageRow{Seq: int64(i + 1), ActorUserID: e.ActorUserID, ActorRole: e.ActorRole, Category: e.Category,
			Action: e.Action, TargetType: e.TargetType, TargetID: e.TargetID, Ip: &ip, Details: []byte(`{"n":"` + e.Details["n"] + `"}`),
			PrevHash: prev, Hash: hash, CreatedAt: pgtype.Timestamptz{Time: at, Valid: true}}
		prev = hash
	}
	return rows
}

// firstBroken is Verify's walk over rows already in memory.
func firstBroken(rows []store.AuditChainPageRow) int64 {
	prev := Genesis
	for _, r := range rows {
		if !entryOK(key, prev, r) {
			return r.Seq
		}
		prev = r.Hash
	}
	return 0
}

func TestEntryCheckFindsTheTamperedRow(t *testing.T) {
	if got := firstBroken(chain(5)); got != 0 {
		t.Fatalf("intact chain broken at %d", got)
	}
	for name, tamper := range map[string]func(r []store.AuditChainPageRow) []store.AuditChainPageRow{
		"action edited": func(r []store.AuditChainPageRow) []store.AuditChainPageRow { r[2].Action = "edited"; return r },
		"details edited": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			r[2].Details = []byte(`{"n":"z"}`)
			return r
		},
		"actor removed": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			r[2].ActorUserID = uuid.NullUUID{}
			return r
		},
		"time moved": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			r[2].CreatedAt.Time = r[2].CreatedAt.Time.Add(time.Microsecond)
			return r
		},
		"ip changed": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			ip := netip.MustParseAddr("198.51.100.1")
			r[2].Ip = &ip
			return r
		},
		"hash rewritten": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			r[2].Hash = crypto.RandomBytes(32)
			return r
		},
		"non-string detail": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			r[2].Details = []byte(`{"n":1}`)
			return r
		},
		// Only the stored link edited: content and hash still match, the pointer doesn't.
		"prev_hash edited": func(r []store.AuditChainPageRow) []store.AuditChainPageRow {
			r[2].PrevHash = crypto.RandomBytes(32)
			return r
		},
	} {
		if got := firstBroken(tamper(chain(5))); got != 3 {
			t.Errorf("%s: broken at %d, want 3", name, got)
		}
	}
	// A deleted row shows as the entry after the gap.
	rows := chain(5)
	if got := firstBroken(append(rows[:2:2], rows[3:]...)); got != 4 {
		t.Errorf("row 3 deleted: broken at %d, want 4", got)
	}
	// Two rows swapped: the first out of place is reported.
	rows = chain(5)
	rows[1], rows[2] = rows[2], rows[1]
	if got := firstBroken(rows); got != 3 {
		t.Errorf("rows swapped: broken at %d, want 3 (now second)", got)
	}
	// Another key can't produce a chain that verifies.
	other := chain(3)
	other[0].Hash = crypto.MAC(make([]byte, 32), []byte("x"))
	if got := firstBroken(other); got != 1 {
		t.Errorf("wrong key: broken at %d, want 1", got)
	}
}
