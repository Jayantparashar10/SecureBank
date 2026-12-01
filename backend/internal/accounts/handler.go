package accounts

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/money"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
	"securebank/internal/store"
)

// Handler serves /api/accounts.
type Handler struct {
	v        *Viewer
	sessions *session.Manager
}

// NewHandler returns the account endpoints.
func NewHandler(v *Viewer, sessions *session.Manager) *Handler {
	return &Handler{v: v, sessions: sessions}
}

// Routes mounts the endpoints for signed-in customers (frozen ones too: they can view).
func (h *Handler) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("customer"))
		r.Get("/accounts", h.list)
		r.Get("/accounts/{account_id}", h.get)
		r.Get("/accounts/{account_id}/transactions", h.transactions)
		r.Get("/accounts/{account_id}/statement.csv", h.statement)
	})
}

const dateLayout = "2006-01-02"

var (
	errFrom  = httpx.Validation(map[string]string{"from": "Use a date like 2026-04-01."})
	errTo    = httpx.Validation(map[string]string{"to": "Use a date like 2026-04-01, on or after the start date."})
	errRange = httpx.Validation(map[string]string{"from": "A statement can cover up to 1 year."})
)

// dateRange reads ?from=&to= (India dates, both included). to defaults to
// today and from to a year before it; the range is at most one year.
func dateRange(r *http.Request) (Range, string, string, error) {
	now := time.Now().In(ist)
	to := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, ist)
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := time.ParseInLocation(dateLayout, v, ist)
		if err != nil {
			return Range{}, "", "", errTo
		}
		to = t
	}
	earliest := to.AddDate(-1, 0, 1)
	from := earliest
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := time.ParseInLocation(dateLayout, v, ist)
		if err != nil {
			return Range{}, "", "", errFrom
		}
		from = t
	}
	switch {
	case from.After(to):
		return Range{}, "", "", errTo
	case from.Before(earliest):
		return Range{}, "", "", errRange
	}
	return Range{From: from, To: to.AddDate(0, 0, 1)}, from.Format(dateLayout), to.Format(dateLayout), nil
}

func (h *Handler) account(w http.ResponseWriter, r *http.Request) (store.Account, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "account_id"))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
		return store.Account{}, false
	}
	a, err := h.v.Get(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, r, err)
		return store.Account{}, false
	}
	return a, true
}

type accountJSON struct {
	ID            uuid.UUID `json:"id"`
	Type          string    `json:"type"`
	AccountNumber string    `json:"account_number,omitempty"`
	MaskedNumber  string    `json:"masked_number"`
	Handle        string    `json:"handle"`
	Balance       string    `json:"balance"`
	Status        string    `json:"status"`
	CreatedAt     string    `json:"created_at,omitempty"`
}

func accountOut(a store.Account) accountJSON {
	return accountJSON{ID: a.ID, Type: a.Type, MaskedNumber: Mask(a.AccountNumber), Handle: a.Handle.String,
		Balance: money.Paise(a.BalancePaise).String(), Status: a.Status}
}

// GET /api/accounts → 200 [{id, type, masked_number, handle, balance, status}]
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	accts, err := h.v.List(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := make([]accountJSON, 0, len(accts))
	for _, a := range accts {
		out = append(out, accountOut(a))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/accounts/{account_id} → 200 the account with its full account_number
func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	a, ok := h.account(w, r)
	if !ok {
		return
	}
	out := accountOut(a)
	out.AccountNumber, out.CreatedAt = a.AccountNumber, a.CreatedAt.Time.UTC().Format(time.RFC3339)
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/accounts/{account_id}/transactions?from=&to=&cursor=&limit= → 200 {items, next_cursor}
func (h *Handler) transactions(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "account_id"))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
		return
	}
	rng, _, _, err := dateRange(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	limit, err := pagination.Limit(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	items, next, err := h.v.Transactions(r.Context(), id, rng, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		ID                 uuid.UUID `json:"id"`
		Reference          string    `json:"reference"`
		Direction          string    `json:"direction"`
		Amount             string    `json:"amount"`
		CounterpartyMasked string    `json:"counterparty_masked"`
		Remark             string    `json:"remark"`
		Status             string    `json:"status"`
		CreatedAt          string    `json:"created_at"`
		BalanceAfter       *string   `json:"balance_after"`
	}
	out := struct {
		Items      []item  `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}{Items: make([]item, 0, len(items))}
	if next != "" {
		out.NextCursor = &next
	}
	for _, t := range items {
		it := item{ID: t.ID, Reference: t.Reference, Direction: "credit", Amount: t.Amount.String(), CounterpartyMasked: t.Counterparty,
			Remark: t.Remark, Status: t.Status, CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339)}
		if t.Debit {
			it.Direction = "debit"
		}
		if t.BalanceAfter != nil {
			b := t.BalanceAfter.String()
			it.BalanceAfter = &b
		}
		out.Items = append(out.Items, it)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/accounts/{account_id}/statement.csv?from=&to= → 200 text/csv attachment
func (h *Handler) statement(w http.ResponseWriter, r *http.Request) {
	rng, from, to, err := dateRange(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	a, ok := h.account(w, r)
	if !ok {
		return
	}
	last4 := a.AccountNumber[len(a.AccountNumber)-4:]
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="statement-`+last4+"-"+from+"-to-"+to+`.csv"`)
	w.WriteHeader(http.StatusOK)
	if err := h.v.WriteCSV(r.Context(), w, a.ID, rng); err != nil {
		// The headers are sent: the download is cut short, and the error goes to the log.
		slog.ErrorContext(r.Context(), "write statement", "error", err.Error())
	}
}
