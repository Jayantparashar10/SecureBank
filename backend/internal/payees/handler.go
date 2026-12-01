package payees

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/validate"
	"securebank/internal/session"
)

// Handler serves /api/payees.
type Handler struct {
	svc      *Service
	sessions *session.Manager
}

// NewHandler returns the payee endpoints.
func NewHandler(svc *Service, sessions *session.Manager) *Handler {
	return &Handler{svc: svc, sessions: sessions}
}

// Routes mounts the endpoints for signed-in customers.
func (h *Handler) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("customer"))
		r.Post("/payees/lookup", h.lookup)
		r.Post("/payees", h.add)
		r.Post("/payees/{payee_id}/verify", h.verify)
		r.Post("/payees/{payee_id}/resend", h.resend)
		r.Get("/payees", h.list)
		r.Delete("/payees/{payee_id}", h.remove)
	})
}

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
	id, err := uuid.Parse(chi.URLParam(r, "payee_id"))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
	}
	return id, err == nil
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// POST /api/payees/lookup {handle_or_account} → 200 {display_name_masked, lookup_token}; generic 404
func (h *Handler) lookup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HandleOrAccount string `json:"handle_or_account" validate:"required,max=64"`
	}
	if !decode(w, r, &req) {
		return
	}
	masked, token, err := h.svc.Lookup(r.Context(), req.HandleOrAccount)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		DisplayNameMasked string `json:"display_name_masked"`
		LookupToken       string `json:"lookup_token"`
	}{masked, token})
}

// POST /api/payees {lookup_token, nickname} → 201 {payee_id, status: "pending_otp", challenge_id}
func (h *Handler) add(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LookupToken string `json:"lookup_token" validate:"required,max=64"`
		Nickname    string `json:"nickname" validate:"required,nickname"`
	}
	if !decode(w, r, &req) {
		return
	}
	id, ch, err := h.svc.Add(r.Context(), req.LookupToken, req.Nickname)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, struct {
		PayeeID     uuid.UUID `json:"payee_id"`
		Status      string    `json:"status"`
		ChallengeID uuid.UUID `json:"challenge_id"`
	}{id, "pending_otp", ch.ID})
}

// POST /api/payees/{payee_id}/resend → 200 {challenge_id}
func (h *Handler) resend(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ch, err := h.svc.Resend(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		ChallengeID uuid.UUID `json:"challenge_id"`
	}{ch.ID})
}

// POST /api/payees/{payee_id}/verify {challenge_id, otp} → 200 {status: "cooling", active_at}
func (h *Handler) verify(w http.ResponseWriter, r *http.Request) {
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
	activeAt, err := h.svc.Verify(r.Context(), id, uuid.MustParse(req.ChallengeID), req.OTP)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status   string `json:"status"`
		ActiveAt string `json:"active_at"`
	}{"cooling", rfc3339(activeAt)})
}

// GET /api/payees → 200 [{id, nickname, display_name_masked, masked_number, status, active_at}]
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.List(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		ID                uuid.UUID `json:"id"`
		Nickname          string    `json:"nickname"`
		DisplayNameMasked string    `json:"display_name_masked"`
		MaskedNumber      string    `json:"masked_number"`
		Status            string    `json:"status"`
		ActiveAt          *string   `json:"active_at"`
	}
	out := make([]item, 0, len(list))
	for _, p := range list {
		it := item{p.ID, p.Nickname, p.NameMasked, p.NumberMasked, p.Status, nil}
		if p.ActiveAt != nil {
			s := rfc3339(*p.ActiveAt)
			it.ActiveAt = &s
		}
		out = append(out, it)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// DELETE /api/payees/{payee_id} → 204
func (h *Handler) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Remove(r.Context(), id); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
