package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
	"securebank/internal/store"
)

// Handler serves the auditor's views (/api/audit/*) and the staff console's
// security events.
type Handler struct {
	pool     *pgxpool.Pool
	sessions *session.Manager
	key      []byte
}

// NewHandler returns the audit endpoints.
func NewHandler(pool *pgxpool.Pool, sessions *session.Manager, key []byte) *Handler {
	return &Handler{pool: pool, sessions: sessions, key: key}
}

// Record appends a security event in its own transaction (a refused request).
func (h *Handler) Record(ctx context.Context, e Event) error { return Record(ctx, h.pool, h.key, e) }

// Routes mounts the endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("auditor"))
		r.Get("/audit/logs", h.logs)
		r.Post("/audit/verify", h.verify)
	})
	r.With(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("support", "manager", "auditor")).
		Get("/staff/security-events", h.securityEvents)
}

var (
	ist           = time.FixedZone("IST", 5*3600+1800)
	actionPattern = regexp.MustCompile(`^[a-z_]{1,64}$`)
	errFrom       = httpx.Validation(map[string]string{"from": "Use a date like 2026-04-01."})
	errTo         = httpx.Validation(map[string]string{"to": "Use a date like 2026-04-01, on or after the start date."})
	beginning     = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	end           = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Filter selects audit entries.
type Filter struct {
	From, To     time.Time // [From, To)
	Action       string    // "" for any
	Reason       string    // details.reason, "" for any (e.g. a refusal's error code)
	SecurityOnly bool
}

// Entry is one audit row as staff see it.
type Entry struct {
	Seq        int64
	At         time.Time
	ActorID    string // customer ID ("" for none)
	ActorRole  string
	Category   string
	Action     string
	TargetType string
	TargetID   string
	IP         string
	Details    map[string]string
}

// List returns a page of entries, newest first.
func List(ctx context.Context, q *store.Queries, f Filter, cursor string, limit int) ([]Entry, string, error) {
	before, ok, err := pagination.DecodeSeq(cursor)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		before = 1<<63 - 1
	}
	ts := func(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
	rows, err := q.ListAuditLog(ctx, store.ListAuditLogParams{BeforeSeq: before, FromAt: ts(f.From), ToAt: ts(f.To), Action: f.Action, Reason: f.Reason,
		SecurityOnly: f.SecurityOnly, MaxRows: int32(limit + 1)}) //nolint:gosec // limit is 1..50
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = pagination.EncodeSeq(rows[limit-1].Seq)
	}
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		e := Entry{Seq: r.Seq, At: r.CreatedAt.Time, ActorID: r.ActorCustomerID.String, ActorRole: r.ActorRole.String, Category: r.Category,
			Action: r.Action, TargetType: r.TargetType.String, TargetID: r.TargetID.String}
		if r.Ip != nil {
			e.IP = r.Ip.String()
		}
		_ = json.Unmarshal(r.Details, &e.Details)
		out = append(out, e)
	}
	return out, next, nil
}

// filter reads ?from=&to= (India dates, both included; absent = no bound) and
// the action filter from the named query parameter.
func filter(r *http.Request, actionParam string) (Filter, error) {
	f := Filter{From: beginning, To: end, Action: r.URL.Query().Get(actionParam), Reason: r.URL.Query().Get("reason")}
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := time.ParseInLocation("2006-01-02", v, ist)
		if err != nil {
			return f, errFrom
		}
		f.From = t
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := time.ParseInLocation("2006-01-02", v, ist)
		if err != nil || t.Before(f.From) {
			return f, errTo
		}
		f.To = t.AddDate(0, 0, 1)
	}
	if f.Action != "" && !actionPattern.MatchString(f.Action) {
		return f, httpx.Validation(map[string]string{actionParam: "Use an action name like login_failed."})
	}
	if f.Reason != "" && !actionPattern.MatchString(f.Reason) {
		return f, httpx.Validation(map[string]string{"reason": "Use a reason like not_found or bad_password."})
	}
	return f, nil
}

type targetJSON struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type entryJSON struct {
	Seq        int64             `json:"seq"`
	OccurredAt string            `json:"occurred_at"`
	Actor      *string           `json:"actor"`
	ActorRole  *string           `json:"actor_role"`
	Category   string            `json:"category"`
	Action     string            `json:"action"`
	Target     *targetJSON       `json:"target"`
	IP         *string           `json:"ip"`
	Details    map[string]string `json:"details"`
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, f Filter) {
	limit, err := pagination.Limit(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	entries, next, err := List(r.Context(), store.New(h.pool), f, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	out := struct {
		Items      []entryJSON `json:"items"`
		NextCursor *string     `json:"next_cursor"`
	}{Items: make([]entryJSON, 0, len(entries)), NextCursor: opt(next)}
	for _, e := range entries {
		j := entryJSON{Seq: e.Seq, OccurredAt: e.At.UTC().Format(time.RFC3339), Actor: opt(e.ActorID), ActorRole: opt(e.ActorRole),
			Category: e.Category, Action: e.Action, IP: opt(e.IP), Details: e.Details}
		if e.TargetType != "" || e.TargetID != "" {
			j.Target = &targetJSON{e.TargetType, e.TargetID}
		}
		if j.Details == nil {
			j.Details = map[string]string{}
		}
		out.Items = append(out.Items, j)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/audit/logs?from=&to=&action=&cursor=&limit= → 200 {items, next_cursor}
func (h *Handler) logs(w http.ResponseWriter, r *http.Request) {
	f, err := filter(r, "action")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.list(w, r, f)
}

// GET /api/staff/security-events?type=&from=&to=&cursor=&limit= → 200 {items, next_cursor}
func (h *Handler) securityEvents(w http.ResponseWriter, r *http.Request) {
	f, err := filter(r, "type")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	f.SecurityOnly = true
	h.list(w, r, f)
}

// POST /api/audit/verify → 200 {valid, checked, broken_at_seq?}
func (h *Handler) verify(w http.ResponseWriter, r *http.Request) {
	res, err := Verify(r.Context(), store.New(h.pool), h.key)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		Valid    bool   `json:"valid"`
		Checked  int64  `json:"checked"`
		BrokenAt *int64 `json:"broken_at_seq,omitempty"`
	}{Valid: res.Valid, Checked: res.Checked}
	if !res.Valid {
		out.BrokenAt = &res.BrokenAt
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}
