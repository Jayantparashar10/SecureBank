package session

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"securebank/internal/platform/httpx"
)

// Routes registers the session endpoints. The caller's group must already run
// LoadAndSave and CSRF.
func (m *Manager) Routes(r chi.Router) {
	r.Get("/auth/csrf", m.handleCSRF)
	r.Post("/auth/logout", m.handleLogout)
	r.With(m.RequireLevel(Onboarding, Full)).Post("/auth/session/keepalive", m.handleKeepalive)
}

// GET /api/auth/csrf: returns the session's CSRF token, starting an anonymous
// session if there is none yet.
func (m *Manager) handleCSRF(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token := m.scs.GetString(ctx, keyCSRF)
	if token == "" {
		token = newCSRFToken()
		m.scs.Put(ctx, keyCSRF, token)
		m.scs.Put(ctx, keyLevel, string(Anonymous))
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		CSRFToken string `json:"csrf_token"`
	}{token})
}

// POST /api/auth/logout: ends the session. The client fetches a new CSRF token afterwards.
func (m *Manager) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := m.Logout(r.Context()); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/auth/session/keepalive: the request itself extends the idle timer
// (see LoadAndSave); this reports the new idle expiry, which can never pass
// the 30-minute absolute deadline, and that deadline.
func (m *Manager) handleKeepalive(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	httpx.WriteJSON(w, http.StatusOK, struct {
		IdleExpiresAt     string `json:"idle_expires_at"`
		AbsoluteExpiresAt string `json:"absolute_expires_at"`
	}{m.IdleExpiry(ctx).UTC().Format(time.RFC3339), m.AbsoluteExpiry(ctx).UTC().Format(time.RFC3339)})
}
