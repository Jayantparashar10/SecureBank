package audit

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/store"
)

// Record appends e in a transaction of its own, for security events that
// have no other change to commit with (a refused request, for one).
func Record(ctx context.Context, pool *pgxpool.Pool, key []byte, e Event) error {
	return db.WithTx(ctx, pool, func(q *store.Queries) error { return Append(ctx, q, key, e) })
}

// Result is what a walk of the chain found.
type Result struct {
	Valid    bool
	Checked  int64
	BrokenAt int64 // the first broken entry's seq, when not Valid
}

const verifyPage = 1000

// Verify walks the whole chain in seq order and reports the first entry that
// doesn't point at the one before it or whose hash doesn't recompute: an
// edited row is reported itself; a deleted one, as the entry after the gap.
// Entries appended while it runs are checked too.
func Verify(ctx context.Context, q *store.Queries, key []byte) (Result, error) {
	var r Result
	prev, after := Genesis, int64(0)
	for {
		rows, err := q.AuditChainPage(ctx, store.AuditChainPageParams{AfterSeq: after, MaxRows: verifyPage})
		if err != nil {
			return r, err
		}
		for _, row := range rows {
			r.Checked++
			if !entryOK(key, prev, row) {
				r.BrokenAt = row.Seq
				return r, nil
			}
			prev, after = row.Hash, row.Seq
		}
		if len(rows) < verifyPage {
			r.Valid = true
			return r, nil
		}
	}
}

// entryOK: the entry points at prev and its hash recomputes from what is stored.
func entryOK(key, prev []byte, row store.AuditChainPageRow) bool {
	if !bytes.Equal(row.PrevHash, prev) {
		return false
	}
	e := Event{ActorUserID: row.ActorUserID, ActorRole: row.ActorRole, Category: row.Category, Action: row.Action,
		TargetType: row.TargetType, TargetID: row.TargetID, RequestID: row.RequestID}
	if row.Ip != nil {
		e.IP = *row.Ip
	}
	if err := json.Unmarshal(row.Details, &e.Details); err != nil {
		return false // details that aren't the string map Append wrote
	}
	return crypto.Equal(row.Hash, crypto.MAC(key, append(append([]byte{}, prev...), Canonical(e, row.CreatedAt.Time)...)))
}
