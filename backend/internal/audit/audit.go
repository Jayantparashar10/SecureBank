// Package audit appends to the hash-chained, insert-only audit log.
// Each entry's hash = HMAC-SHA256(AUDIT_HMAC_KEY, prev_hash + canonical JSON),
// so editing, deleting or reordering a row breaks the chain; Verify recomputes
// the chain with Canonical.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/logging"
	"securebank/internal/store"
)

// Categories (CHECK constraint on audit_log.category).
const (
	Security = "security"
	Account  = "account"
	Money    = "money"
	Staff    = "staff"
)

// Event is one audited action. Details must never hold secrets.
type Event struct {
	ActorUserID uuid.NullUUID
	ActorRole   string
	Category    string
	Action      string
	TargetType  string
	TargetID    string
	IP          netip.Addr
	RequestID   uuid.NullUUID
	Details     map[string]string
}

// New starts an event by the given actor, taking the client IP and request ID
// from the request context.
func New(ctx context.Context, actorID uuid.UUID, actorRole, category, action string) Event {
	e := Event{ActorUserID: uuid.NullUUID{UUID: actorID, Valid: actorID != uuid.Nil}, ActorRole: actorRole,
		Category: category, Action: action, IP: httpx.ClientIP(ctx)}
	if id, err := uuid.Parse(logging.RequestID(ctx)); err == nil {
		e.RequestID = uuid.NullUUID{UUID: id, Valid: true}
	}
	return e
}

// Genesis is the prev_hash of the first entry.
var Genesis = make([]byte, 32)

// Append adds e to the chain. Call it with the transaction that makes the
// change, so the change and its audit entry commit or roll back together.
func Append(ctx context.Context, q *store.Queries, key []byte, e Event) error {
	if err := q.LockAuditChain(ctx); err != nil {
		return err
	}
	prev, err := q.LastAuditHash(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		prev = Genesis
	} else if err != nil {
		return err
	}
	if e.Details == nil {
		e.Details = map[string]string{}
	}
	details, err := json.Marshal(e.Details) // map keys are sorted: deterministic
	if err != nil {
		return err
	}
	at := time.Now().UTC().Truncate(time.Microsecond) // Postgres stores microseconds
	sum := crypto.MAC(key, append(append([]byte{}, prev...), Canonical(e, at)...))

	var ip *netip.Addr
	if e.IP.IsValid() {
		ip = &e.IP
	}
	err = q.InsertAudit(ctx, store.InsertAuditParams{
		ActorUserID: e.ActorUserID,
		ActorRole:   text(e.ActorRole),
		Category:    e.Category,
		Action:      e.Action,
		TargetType:  text(e.TargetType),
		TargetID:    text(e.TargetID),
		Ip:          ip,
		RequestID:   e.RequestID,
		Details:     details,
		PrevHash:    prev,
		Hash:        sum,
		CreatedAt:   pgtype.Timestamptz{Time: at, Valid: true},
	})
	if err == nil && e.Category == Security {
		if wrote, ok := ctx.Value(securityKey{}).(*atomic.Bool); ok {
			wrote.Store(true)
		}
	}
	return err
}

type securityKey struct{}

// WatchSecurity returns ctx with a flag that Append raises when it appends a
// security event, so the denial audit can tell that the handler already
// recorded this request's refusal (a failed sign-in writes login_failed).
func WatchSecurity(ctx context.Context) (context.Context, func() bool) {
	wrote := new(atomic.Bool)
	return context.WithValue(ctx, securityKey{}, wrote), wrote.Load
}

// Canonical is the JSON the hash covers: every stored field except seq and
// the hashes, in a fixed order.
func Canonical(e Event, at time.Time) []byte {
	actor, reqID, ip := "", "", ""
	if e.ActorUserID.Valid {
		actor = e.ActorUserID.UUID.String()
	}
	if e.RequestID.Valid {
		reqID = e.RequestID.UUID.String()
	}
	if e.IP.IsValid() {
		ip = e.IP.String()
	}
	raw, _ := json.Marshal(struct {
		ActorUserID string            `json:"actor_user_id"`
		ActorRole   string            `json:"actor_role"`
		Category    string            `json:"category"`
		Action      string            `json:"action"`
		TargetType  string            `json:"target_type"`
		TargetID    string            `json:"target_id"`
		IP          string            `json:"ip"`
		RequestID   string            `json:"request_id"`
		Details     map[string]string `json:"details"`
		CreatedAt   string            `json:"created_at"`
	}{actor, e.ActorRole, e.Category, e.Action, e.TargetType, e.TargetID, ip, reqID, e.Details, at.UTC().Format(time.RFC3339Nano)})
	return raw
}

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }
