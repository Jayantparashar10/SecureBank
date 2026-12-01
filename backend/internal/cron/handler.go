package cron

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/httpx"
)

// Handler serves the cron route. onDeny is called for a missing or wrong
// bearer (audited by the router as a security event).
type Handler struct {
	svc    *Service
	bearer []byte // "Bearer " + CRON_SECRET
	onDeny func(*http.Request)
}

func NewHandler(svc *Service, secret string, onDeny func(*http.Request)) *Handler {
	return &Handler{svc: svc, bearer: []byte("Bearer " + secret), onDeny: onDeny}
}

func (h *Handler) Routes(r chi.Router) {
	r.Get("/internal/cron/cleanup", h.cleanup)
}

func (h *Handler) cleanup(w http.ResponseWriter, r *http.Request) {
	// Constant time over the whole header; only the length can differ in timing.
	if !crypto.Equal([]byte(r.Header.Get("Authorization")), h.bearer) {
		if h.onDeny != nil {
			h.onDeny(r)
		}
		httpx.WriteError(w, r, httpx.ErrUnauthenticated)
		return
	}
	res, err := h.svc.Run(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
