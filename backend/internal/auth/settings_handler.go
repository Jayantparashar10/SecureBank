package auth

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/otp"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
)

// settingsRoutes registers the password recovery and security settings endpoints.
func (h *Handler) settingsRoutes(r chi.Router) {
	r.Post("/auth/password/forgot", h.forgotPassword)
	r.Post("/auth/password/reset", h.resetPassword)

	r.Group(func(r chi.Router) { // customers and staff
		r.Use(h.sessions.RequireLevel(session.Full))
		r.Post("/me/otp", h.settingsOTP)
		r.Post("/me/password", h.changePassword)
		r.Post("/me/recovery-codes", h.regenerateRecoveryCodes)
		r.Get("/me/sessions", h.listSessions)
		r.Delete("/me/sessions/{session_id}", h.revokeSession)
		r.Get("/me/devices", h.listDevices)
		r.Delete("/me/devices/{device_id}", h.revokeDevice)
		r.Get("/me/login-history", h.loginHistory)
		r.Get("/me/profile", h.profile)
	})
	r.Group(func(r chi.Router) { // customers only
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("customer"))
		r.Post("/me/pin", h.changePIN)
		r.Post("/me/email/start", h.startEmailChange)
		r.Post("/me/email/confirm", h.confirmEmailChange)
		r.Post("/me/freeze", h.freeze)
	})
}

type forgotRequest struct {
	CustomerID   string `json:"customer_id" validate:"required,customer_id"`
	CaptchaToken string `json:"captcha_token" validate:"required,max=2048"`
}

// POST /api/auth/password/forgot (public) → 202 {challenge_id}, the same for unknown IDs
func (h *Handler) forgotPassword(w http.ResponseWriter, r *http.Request) {
	var req forgotRequest
	if !decode(w, r, &req) {
		return
	}
	id, err := h.svc.ForgotPassword(r.Context(), req.CustomerID, req.CaptchaToken, client(r))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, challengeResponse{id})
}

type resetRequest struct {
	ChallengeID string `json:"challenge_id" validate:"required,uuid"`
	OTP         string `json:"otp" validate:"required,otp6"`
	NewPassword string `json:"new_password" validate:"required,max=1024"`
}

// POST /api/auth/password/reset (public, same browser session as forgot) → 204
func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request) {
	var req resetRequest
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.ResetPassword(r.Context(), uuid.MustParse(req.ChallengeID), req.OTP, req.NewPassword); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type settingsOTPRequest struct {
	Purpose string `json:"purpose" validate:"required,oneof=change_password change_pin pin_reset"`
}

// POST /api/me/otp → 202 {challenge_id}
func (h *Handler) settingsOTP(w http.ResponseWriter, r *http.Request) {
	var req settingsOTPRequest
	if !decode(w, r, &req) {
		return
	}
	id, err := h.svc.RequestSettingsOTP(r.Context(), otp.Purpose(req.Purpose))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, challengeResponse{id})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required,max=1024"`
	TOTPCode        string `json:"totp_code" validate:"required,otp6"`
	ChallengeID     string `json:"challenge_id" validate:"required,uuid"`
	OTP             string `json:"otp" validate:"required,otp6"`
	NewPassword     string `json:"new_password" validate:"required,max=1024"`
}

// POST /api/me/password → 204; other sessions revoked
func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if !decode(w, r, &req) {
		return
	}
	err := h.svc.ChangePassword(r.Context(), ChangePasswordInput{CurrentPassword: req.CurrentPassword, TOTPCode: req.TOTPCode,
		ChallengeID: uuid.MustParse(req.ChallengeID), OTP: req.OTP, NewPassword: req.NewPassword})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type changePINRequest struct {
	TOTPCode    string `json:"totp_code" validate:"required,otp6"`
	ChallengeID string `json:"challenge_id" validate:"required,uuid"`
	OTP         string `json:"otp" validate:"required,otp6"`
	NewPIN      string `json:"new_pin" validate:"required,pin6"`
}

// POST /api/me/pin (customer) → 204; also unlocks a locked PIN
func (h *Handler) changePIN(w http.ResponseWriter, r *http.Request) {
	var req changePINRequest
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.ChangePIN(r.Context(), req.TOTPCode, uuid.MustParse(req.ChallengeID), req.OTP, req.NewPIN); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type startEmailRequest struct {
	NewEmail string `json:"new_email" validate:"required,max=254,email"`
	TOTPCode string `json:"totp_code" validate:"required,otp6"`
}

// POST /api/me/email/start (customer) → 202 {old_challenge_id, new_challenge_id}
func (h *Handler) startEmailChange(w http.ResponseWriter, r *http.Request) {
	var req startEmailRequest
	if !decode(w, r, &req) {
		return
	}
	ch, err := h.svc.StartEmailChange(r.Context(), req.NewEmail, req.TOTPCode)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, struct {
		Old uuid.UUID `json:"old_challenge_id"`
		New uuid.UUID `json:"new_challenge_id"`
	}{ch.Old, ch.New})
}

type confirmEmailRequest struct {
	OldChallengeID string `json:"old_challenge_id" validate:"required,uuid"`
	OldOTP         string `json:"old_otp" validate:"required,otp6"`
	NewChallengeID string `json:"new_challenge_id" validate:"required,uuid"`
	NewOTP         string `json:"new_otp" validate:"required,otp6"`
}

// POST /api/me/email/confirm (customer) → 204
func (h *Handler) confirmEmailChange(w http.ResponseWriter, r *http.Request) {
	var req confirmEmailRequest
	if !decode(w, r, &req) {
		return
	}
	err := h.svc.ConfirmEmailChange(r.Context(), uuid.MustParse(req.OldChallengeID), req.OldOTP, uuid.MustParse(req.NewChallengeID), req.NewOTP)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type totpOnlyRequest struct {
	TOTPCode string `json:"totp_code" validate:"required,otp6"`
}

// POST /api/me/recovery-codes → 200 {recovery_codes}
func (h *Handler) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req totpOnlyRequest
	if !decode(w, r, &req) {
		return
	}
	codes, err := h.svc.RegenerateRecoveryCodes(r.Context(), req.TOTPCode)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{codes})
}

// POST /api/me/freeze (customer) → 204; accounts frozen, session ended
func (h *Handler) freeze(w http.ResponseWriter, r *http.Request) {
	var req totpOnlyRequest
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.Freeze(r.Context(), req.TOTPCode); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// GET /api/me/sessions → 200 [{id, device_label, ip, created_at, last_seen_at, current}]
func (h *Handler) listSessions(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.ListSessions(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		ID          uuid.UUID `json:"id"`
		DeviceLabel string    `json:"device_label"`
		IP          string    `json:"ip"`
		CreatedAt   string    `json:"created_at"`
		LastSeenAt  string    `json:"last_seen_at"`
		Current     bool      `json:"current"`
	}
	out := make([]item, 0, len(list))
	for _, s := range list {
		out = append(out, item{s.ID, s.DeviceLabel, s.IP, rfc3339(s.CreatedAt), rfc3339(s.LastSeen), s.Current})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// pathID parses a UUID path parameter; anything else is a 404, like a missing row.
func pathID(r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	return id, err == nil
}

// DELETE /api/me/sessions/{session_id} → 204
func (h *Handler) revokeSession(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "session_id")
	if !ok {
		httpx.WriteError(w, r, httpx.ErrNotFound)
		return
	}
	if err := h.svc.RevokeSession(r.Context(), id); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/me/profile → 200 {customer_id, full_name, email_masked, mobile_masked, created_at}
func (h *Handler) profile(w http.ResponseWriter, r *http.Request) {
	p, err := h.svc.Profile(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		CustomerID   string `json:"customer_id"`
		FullName     string `json:"full_name"`
		EmailMasked  string `json:"email_masked"`
		MobileMasked string `json:"mobile_masked"`
		CreatedAt    string `json:"created_at"`
	}{p.CustomerID, p.FullName, p.EmailMasked, p.MobileMasked, rfc3339(p.CreatedAt)})
}

// GET /api/me/devices → 200 [{id, label, first_seen_at, last_seen_at}]
func (h *Handler) listDevices(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.ListDevices(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		ID          uuid.UUID `json:"id"`
		Label       string    `json:"label"`
		FirstSeenAt string    `json:"first_seen_at"`
		LastSeenAt  string    `json:"last_seen_at"`
	}
	out := make([]item, 0, len(list))
	for _, d := range list {
		out = append(out, item{d.ID, d.Label, rfc3339(d.FirstSeen), rfc3339(d.LastSeen)})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// DELETE /api/me/devices/{device_id} → 204
func (h *Handler) revokeDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "device_id")
	if !ok {
		httpx.WriteError(w, r, httpx.ErrNotFound)
		return
	}
	if err := h.svc.RevokeDevice(r.Context(), id); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/me/login-history?cursor=&limit=1..50 → 200 {items, next_cursor}
func (h *Handler) loginHistory(w http.ResponseWriter, r *http.Request) {
	limit, err := pagination.Limit(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	items, next, err := h.svc.LoginHistory(r.Context(), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		At          string `json:"at"`
		IP          string `json:"ip"`
		DeviceLabel string `json:"device_label"`
		Outcome     string `json:"outcome"`
	}
	out := struct {
		Items      []item  `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}{Items: make([]item, 0, len(items))}
	for _, e := range items {
		out.Items = append(out.Items, item{rfc3339(e.At), e.IP, e.DeviceLabel, e.Outcome})
	}
	if next != "" {
		out.NextCursor = &next
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}
