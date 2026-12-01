package notify

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
)

// Handler serves /api/me/notifications.
type Handler struct {
	svc      *Service
	sessions *session.Manager
}

// NewHandler returns the notification endpoints.
func NewHandler(svc *Service, sessions *session.Manager) *Handler {
	return &Handler{svc: svc, sessions: sessions}
}

// Routes mounts the endpoints for signed-in customers and staff.
func (h *Handler) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full))
		r.Get("/me/notifications", h.list)
		r.Post("/me/notifications/{notification_id}/read", h.read)
	})
}

var errUnreadOnly = httpx.Validation(map[string]string{"unread_only": "Use true or false."})

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// GET /api/me/notifications?cursor=&limit=&unread_only= → 200 {items, unread_count, next_cursor}
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	limit, err := pagination.Limit(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var unreadOnly bool
	switch r.URL.Query().Get("unread_only") {
	case "", "false":
	case "true":
		unreadOnly = true
	default:
		httpx.WriteError(w, r, errUnreadOnly)
		return
	}
	items, unread, next, err := h.svc.List(r.Context(), r.URL.Query().Get("cursor"), limit, unreadOnly)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		ID        uuid.UUID `json:"id"`
		Kind      string    `json:"kind"`
		Title     string    `json:"title"`
		Body      string    `json:"body"`
		ReadAt    *string   `json:"read_at"`
		CreatedAt string    `json:"created_at"`
	}
	out := struct {
		Items       []item  `json:"items"`
		UnreadCount int     `json:"unread_count"`
		NextCursor  *string `json:"next_cursor"`
	}{Items: make([]item, 0, len(items)), UnreadCount: unread}
	if next != "" {
		out.NextCursor = &next
	}
	for _, n := range items {
		it := item{ID: n.ID, Kind: n.Kind, Title: n.Title, Body: n.Body, CreatedAt: rfc3339(n.CreatedAt)}
		if n.ReadAt != nil {
			s := rfc3339(*n.ReadAt)
			it.ReadAt = &s
		}
		out.Items = append(out.Items, it)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// POST /api/me/notifications/{notification_id}/read → 204
func (h *Handler) read(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "notification_id"))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
		return
	}
	if err := h.svc.MarkRead(r.Context(), id); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
