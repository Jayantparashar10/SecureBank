package transfers

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/money"
	"securebank/internal/platform/pagination"
	"securebank/internal/platform/validate"
	"securebank/internal/session"
)

// Handler serves /api/transfers.
type Handler struct {
	svc      *Service
	sessions *session.Manager
}

// NewHandler returns the transfer endpoints.
func NewHandler(svc *Service, sessions *session.Manager) *Handler {
	return &Handler{svc: svc, sessions: sessions}
}

// Routes mounts the endpoints for signed-in customers.
func (h *Handler) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("customer"))
		r.Post("/transfers", h.create)
		r.Post("/transfers/{transfer_id}/pin", h.pin)
		r.Post("/transfers/{transfer_id}/otp/resend", h.resend)
		r.Post("/transfers/{transfer_id}/confirm", h.confirm)
		r.Post("/transfers/{transfer_id}/cancel", h.cancel)
		r.Get("/transfers/{transfer_id}", h.get)
		r.Get("/limits", h.limits)
	})
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("manager"))
		r.Get("/staff/transfers/held", h.held)
		r.Post("/staff/transfers/{transfer_id}/release", h.release)
		r.Post("/staff/transfers/{transfer_id}/reject", h.reject)
	})
}

// GET /api/limits (customer) → 200 {per_transfer, daily, used_today, daily_remaining, daily_used_percent, transfers_this_hour, hourly_max}
func (h *Handler) limits(w http.ResponseWriter, r *http.Request) {
	u, err := h.svc.Usage(r.Context(), h.sessions.UserUUID(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		PerTransfer       string `json:"per_transfer"`
		Daily             string `json:"daily"`
		UsedToday         string `json:"used_today"`
		DailyRemaining    string `json:"daily_remaining"`
		DailyUsedPercent  int    `json:"daily_used_percent"`
		TransfersThisHour int    `json:"transfers_this_hour"`
		HourlyMax         int    `json:"hourly_max"`
	}{u.PerTransfer.String(), u.Daily.String(), u.UsedToday.String(), u.DailyRemaining.String(), u.DailyUsedPercent, u.TransfersThisHour, u.HourlyMax})
}

var errKey = &httpx.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "Send an Idempotency-Key header with a new UUID for each transfer."}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := httpx.DecodeJSON(r, dst); err != nil {
		httpx.WriteError(w, r, err)
		return false
	}
	if fields := validate.Struct(dst); fields != nil {
		httpx.WriteError(w, r, httpx.Validation(fields))
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "transfer_id"))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
	}
	return id, err == nil
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

type summaryJSON struct {
	Amount      string `json:"amount"`
	FromMasked  string `json:"from_masked"`
	PayeeMasked string `json:"payee_masked"`
}

func summaryOut(s Summary) summaryJSON {
	return summaryJSON{money.Paise(s.Transfer.AmountPaise).String(), s.FromMasked, s.PayeeMasked}
}

// POST /api/transfers (Idempotency-Key) {from_account_id, payee_id, amount, remark}
// → 201 {transfer_id, reference, status, summary, expires_at}
func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	key, err := uuid.Parse(r.Header.Get("Idempotency-Key"))
	if err != nil {
		httpx.WriteError(w, r, errKey)
		return
	}
	var req struct {
		FromAccountID string `json:"from_account_id" validate:"required,uuid"`
		PayeeID       string `json:"payee_id" validate:"required,uuid"`
		Amount        string `json:"amount" validate:"required,amount"`
		Remark        string `json:"remark" validate:"max=100,text"`
	}
	if !decode(w, r, &req) {
		return
	}
	s, err := h.svc.Create(r.Context(), key, Draft{uuid.MustParse(req.FromAccountID), uuid.MustParse(req.PayeeID), req.Amount, req.Remark})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, struct {
		TransferID uuid.UUID   `json:"transfer_id"`
		Reference  string      `json:"reference"`
		Status     string      `json:"status"`
		Summary    summaryJSON `json:"summary"`
		ExpiresAt  string      `json:"expires_at"`
	}{s.Transfer.ID, s.Transfer.Reference, s.Transfer.Status, summaryOut(s), rfc3339(s.Transfer.ExpiresAt.Time)})
}

type challengeJSON struct {
	Status       string    `json:"status,omitempty"`
	ChallengeID  uuid.UUID `json:"challenge_id"`
	OTPExpiresAt string    `json:"otp_expires_at"`
}

// POST /api/transfers/{transfer_id}/pin {pin} → 200 {status: "awaiting_otp", challenge_id, otp_expires_at}
func (h *Handler) pin(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		PIN string `json:"pin" validate:"required,pin6"`
	}
	if !decode(w, r, &req) {
		return
	}
	ch, err := h.svc.SubmitPIN(r.Context(), id, req.PIN)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, challengeJSON{"awaiting_otp", ch.ID, rfc3339(ch.ExpiresAt)})
}

// POST /api/transfers/{transfer_id}/otp/resend → 200 {challenge_id, otp_expires_at}
func (h *Handler) resend(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ch, err := h.svc.ResendOTP(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, challengeJSON{"", ch.ID, rfc3339(ch.ExpiresAt)})
}

// POST /api/transfers/{transfer_id}/confirm {challenge_id, otp} → 200 {status, reference, new_balance}
func (h *Handler) confirm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		ChallengeID string `json:"challenge_id" validate:"required,uuid"`
		OTP         string `json:"otp" validate:"required,otp6"`
	}
	if !decode(w, r, &req) {
		return
	}
	res, err := h.svc.Confirm(r.Context(), id, uuid.MustParse(req.ChallengeID), req.OTP)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status     string `json:"status"`
		Reference  string `json:"reference"`
		NewBalance string `json:"new_balance"`
	}{res.Status, res.Reference, res.NewBalance.String()})
}

// POST /api/transfers/{transfer_id}/cancel → 200 {status: "cancelled"}
func (h *Handler) cancel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Cancel(r.Context(), id); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"cancelled"})
}

// GET /api/transfers/{transfer_id} → 200 the transfer with its status history
func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	d, err := h.svc.Get(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t := d.Transfer
	type change struct {
		Status string `json:"status"`
		At     string `json:"at"`
	}
	out := struct {
		TransferID  uuid.UUID   `json:"transfer_id"`
		Reference   string      `json:"reference"`
		Status      string      `json:"status"`
		Summary     summaryJSON `json:"summary"`
		Remark      string      `json:"remark"`
		HoldReason  *string     `json:"hold_reason"`
		CreatedAt   string      `json:"created_at"`
		CompletedAt *string     `json:"completed_at"`
		ExpiresAt   *string     `json:"expires_at"` // drafts only: when an untouched draft expires
		History     []change    `json:"history"`
	}{TransferID: t.ID, Reference: t.Reference, Status: t.Status, Summary: summaryOut(d.Summary), Remark: t.Remark,
		CreatedAt: rfc3339(t.CreatedAt.Time), History: make([]change, 0, len(d.History))}
	if t.HoldReason.Valid {
		out.HoldReason = &t.HoldReason.String
	}
	if t.CompletedAt.Valid {
		c := rfc3339(t.CompletedAt.Time)
		out.CompletedAt = &c
	}
	if (t.Status == "awaiting_pin" || t.Status == "awaiting_otp") && t.ExpiresAt.Valid {
		e := rfc3339(t.ExpiresAt.Time)
		out.ExpiresAt = &e
	}
	for _, c := range d.History {
		out.History = append(out.History, change{c.Status, rfc3339(c.At)})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/staff/transfers/held?cursor=&limit= → 200 {items: [{transfer_id, reference, customer_id, amount, hold_reason, created_at}], next_cursor}
func (h *Handler) held(w http.ResponseWriter, r *http.Request) {
	limit, err := pagination.Limit(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	items, next, err := h.svc.Held(r.Context(), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		TransferID uuid.UUID `json:"transfer_id"`
		Reference  string    `json:"reference"`
		CustomerID string    `json:"customer_id"`
		Amount     string    `json:"amount"`
		HoldReason string    `json:"hold_reason"`
		CreatedAt  string    `json:"created_at"`
	}
	out := struct {
		Items      []item  `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}{Items: make([]item, 0, len(items))}
	if next != "" {
		out.NextCursor = &next
	}
	for _, t := range items {
		out.Items = append(out.Items, item{t.ID, t.Reference, t.CustomerID, t.Amount.String(), t.HoldReason, rfc3339(t.CreatedAt)})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// POST /api/staff/transfers/{transfer_id}/release {totp_code} → 200 {status: "completed" | "failed"}
func (h *Handler) release(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code" validate:"required,otp6"`
	}
	if !decode(w, r, &req) {
		return
	}
	res, err := h.svc.Release(r.Context(), id, req.TOTPCode)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{res.Status})
}

// POST /api/staff/transfers/{transfer_id}/reject {reason} → 200 {status: "rejected"}
func (h *Handler) reject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason" validate:"required,max=500,text"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.Reject(r.Context(), id, req.Reason); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"rejected"})
}
