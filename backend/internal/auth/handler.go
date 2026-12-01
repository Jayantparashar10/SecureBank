package auth

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/platform/validate"
	"securebank/internal/session"
)

// Handler is the HTTP layer for the account flows: decode, validate, call the
// service, encode.
type Handler struct {
	svc      *Service
	sessions *session.Manager
	limiter  *ratelimit.Limiter
}

// NewHandler returns the account endpoints.
func NewHandler(svc *Service, sessions *session.Manager, limiter *ratelimit.Limiter) *Handler {
	return &Handler{svc: svc, sessions: sessions, limiter: limiter}
}

// Routes registers the endpoints. The group must already run the session and CSRF middleware.
func (h *Handler) Routes(r chi.Router) {
	r.With(h.limiter.PerIP(ratelimit.Register)).Post("/auth/register", h.register)
	r.With(h.limiter.PerIP(ratelimit.Login)).Post("/auth/login", h.login)
	r.With(h.sessions.RequireLevel(session.Pre2FA)).Post("/auth/login/totp", h.loginSecondFactor)
	r.With(h.sessions.RequireLevel(session.Pre2FA)).Post("/auth/login/verify-email", h.loginVerifyEmail)
	// Not pre-2FA: that level reaches only the second-factor endpoints.
	r.With(h.sessions.RequireLevel(session.Onboarding, session.Full)).Get("/auth/me", h.me)
	r.With(h.sessions.RequireLevel(session.Onboarding, session.Full), h.sessions.RequireRole("customer")).
		Get("/onboarding/status", h.onboardingStatus)
	h.settingsRoutes(r)
	r.Route("/onboarding/email", func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Onboarding))
		r.Post("/verify", h.verifyEmail)
		r.Post("/resend", h.resendVerification)
	})
	r.Route("/onboarding/totp", func(r chi.Router) {
		r.Use(h.requireEnrolment)
		r.Post("/start", h.startTOTP)
		r.Post("/confirm", h.confirmTOTP)
	})
	r.With(h.sessions.RequireLevel(session.Onboarding), h.RequireVerifiedEmail, h.RequireAuthenticator).
		Post("/onboarding/pin", h.setPIN)
}

// requireEnrolment guards authenticator setup: onboarding with a verified
// email, or a pre-2FA re-enrolment whose email code was verified. Anything
// else is 401 if the level is wrong, 409 if a step is missing.
func (h *Handler) requireEnrolment(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		level := h.sessions.Level(ctx)
		if level != session.Onboarding && level != session.Pre2FA {
			httpx.WriteError(w, r, httpx.ErrUnauthenticated)
			return
		}
		ok, err := h.svc.MayEnrol(ctx)
		switch {
		case err != nil:
			httpx.WriteError(w, r, err)
		case ok:
			next.ServeHTTP(w, r)
		case level == session.Pre2FA:
			httpx.WriteError(w, r, httpx.ErrUnauthenticated) // a normal sign-in never re-enrols
		default:
			httpx.WriteError(w, r, errVerifyEmailFirst)
		}
	})
}

// RequireOnboardingStep lets a request through only when the user's next
// onboarding step is want (for example, KYC needs email, authenticator and
// PIN done): 409 otherwise. The API enforces the order, not the frontend.
func (h *Handler) RequireOnboardingStep(want string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m, err := h.svc.Me(r.Context())
			switch {
			case err != nil:
				httpx.WriteError(w, r, err)
			case m.OnboardingStep != want:
				httpx.WriteError(w, r, &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: stepMessages[m.OnboardingStep]})
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

var stepMessages = map[string]string{
	StepVerifyEmail: "Verify your email address first.",
	StepTOTPSetup:   "Set up your authenticator app first.",
	StepPINSetup:    "Set your transaction PIN first.",
	StepKYC:         "Upload your identity document first.",
	StepKYCPending:  "Your document is already under review.",
	"":              "Your account is already set up.",
}

// GET /api/onboarding/status (onboarding, customer) → 200 {step, kyc_status, reject_reason?}
func (h *Handler) onboardingStatus(w http.ResponseWriter, r *http.Request) {
	st, err := h.svc.OnboardingStatus(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		Step         string  `json:"step"`
		KYCStatus    string  `json:"kyc_status"`
		RejectReason *string `json:"reject_reason,omitempty"`
	}{Step: st.Step, KYCStatus: st.KYCStatus}
	if st.RejectReason != "" {
		out.RejectReason = &st.RejectReason
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// RequireAuthenticator stops the PIN step until the authenticator is confirmed: 409.
func (h *Handler) RequireAuthenticator(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok, err := h.svc.AuthenticatorConfirmed(r.Context())
		if err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		if !ok {
			httpx.WriteError(w, r, errSetUpTOTPFirst)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireVerifiedEmail stops onboarding steps after email verification (the
// authenticator) until the email is verified: 409 otherwise. The API
// enforces the step order; the frontend's redirects are only convenience.
func (h *Handler) RequireVerifiedEmail(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok, err := h.svc.EmailVerified(r.Context())
		if err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		if !ok {
			httpx.WriteError(w, r, errVerifyEmailFirst)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type registerRequest struct {
	FullName     string `json:"full_name" validate:"required,name"`
	Email        string `json:"email" validate:"required,max=254,email"`
	Mobile       string `json:"mobile" validate:"required,mobile"`
	Password     string `json:"password" validate:"required"` // policy checked by the service
	CaptchaToken string `json:"captcha_token" validate:"required"`
}

type challengeResponse struct {
	ChallengeID uuid.UUID `json:"challenge_id"`
}

// POST /api/auth/register (public) → 202 {challenge_id}
func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decode(w, r, &req) {
		return
	}
	id, err := h.svc.Register(r.Context(), RegisterInput(req), client(r))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, challengeResponse{id})
}

type verifyEmailRequest struct {
	ChallengeID string `json:"challenge_id" validate:"required,uuid"`
	OTP         string `json:"otp" validate:"required,otp6"`
}

// POST /api/onboarding/email/verify (onboarding) → 200 {customer_id, next}
func (h *Handler) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var req verifyEmailRequest
	if !decode(w, r, &req) {
		return
	}
	customerID, err := h.svc.VerifyEmail(r.Context(), uuid.MustParse(req.ChallengeID), req.OTP)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		CustomerID string `json:"customer_id"`
		Next       string `json:"next"`
	}{customerID, "totp_setup"})
}

// POST /api/onboarding/email/resend (onboarding) → 202 {challenge_id}
func (h *Handler) resendVerification(w http.ResponseWriter, r *http.Request) {
	id, err := h.svc.ResendVerification(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, challengeResponse{id})
}

// POST /api/onboarding/totp/start (onboarding, email verified) → 200 {qr_png_base64, manual_key}
func (h *Handler) startTOTP(w http.ResponseWriter, r *http.Request) {
	e, err := h.svc.StartTOTP(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		QRPNGBase64 string `json:"qr_png_base64"`
		ManualKey   string `json:"manual_key"`
	}{e.QRPNGBase64, e.ManualKey})
}

type confirmTOTPRequest struct {
	Code string `json:"code" validate:"required,otp6"`
}

// POST /api/onboarding/totp/confirm (onboarding, email verified) → 200 {recovery_codes};
// a pre-2FA re-enrolment confirm also completes the sign-in and adds sign_in.
func (h *Handler) confirmTOTP(w http.ResponseWriter, r *http.Request) {
	var req confirmTOTPRequest
	if !decode(w, r, &req) {
		return
	}
	codes, login, err := h.svc.ConfirmTOTP(r.Context(), req.Code, deviceCookie(r), client(r))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		RecoveryCodes []string       `json:"recovery_codes"`
		SignIn        *fullLoginJSON `json:"sign_in,omitempty"`
	}{RecoveryCodes: codes}
	if login != nil {
		setDeviceCookie(w, login.DeviceCookie)
		signIn := newFullLoginJSON(*login)
		out.SignIn = &signIn
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

type setPINRequest struct {
	PIN        string `json:"pin" validate:"required,pin6"`
	PINConfirm string `json:"pin_confirm" validate:"required,pin6"`
}

// POST /api/onboarding/pin (onboarding, email verified, authenticator confirmed) → 204
func (h *Handler) setPIN(w http.ResponseWriter, r *http.Request) {
	var req setPINRequest
	if !decode(w, r, &req) {
		return
	}
	if req.PIN != req.PINConfirm {
		httpx.WriteError(w, r, httpx.Validation(map[string]string{"pin_confirm": "The two PINs don't match."}))
		return
	}
	if err := h.svc.SetPIN(r.Context(), req.PIN); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Login ----

// DeviceCookieName is the remembered-device cookie.
const DeviceCookieName = "__Host-sb_device"

func deviceCookie(r *http.Request) string {
	if c, err := r.Cookie(DeviceCookieName); err == nil {
		return c.Value
	}
	return ""
}

func setDeviceCookie(w http.ResponseWriter, value string) {
	if value == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: DeviceCookieName, Value: value, Path: "/", MaxAge: 400 * 24 * 60 * 60, // browsers cap at 400 days
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func client(r *http.Request) Client {
	return Client{IP: httpx.ClientIP(r.Context()), UserAgent: r.UserAgent()}
}

type loginRequest struct {
	CustomerID   string `json:"customer_id" validate:"required,customer_id"`
	Password     string `json:"password" validate:"required,max=1024"` // bounds the hashing work
	CaptchaToken string `json:"captcha_token" validate:"max=2048"`
}

// POST /api/auth/login (public) → 200 {next, challenge_id?}
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := h.svc.Login(r.Context(), LoginInput(req), client(r))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		Next        string     `json:"next"`
		ChallengeID *uuid.UUID `json:"challenge_id,omitempty"`
	}{Next: res.Next}
	if res.ChallengeID != uuid.Nil {
		out.ChallengeID = &res.ChallengeID
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

type secondFactorRequest struct {
	Code         string `json:"code" validate:"omitempty,otp6"`
	RecoveryCode string `json:"recovery_code" validate:"omitempty,max=32"`
}

type userJSON struct {
	CustomerID *string `json:"customer_id"`
	FullName   string  `json:"full_name"`
	Role       string  `json:"role"`
	Status     string  `json:"status"`
}

// POST /api/auth/login/totp (pre-2FA) → 200 {user, previous_login, new_device}
func (h *Handler) loginSecondFactor(w http.ResponseWriter, r *http.Request) {
	var req secondFactorRequest
	if !decode(w, r, &req) {
		return
	}
	if (req.Code == "") == (req.RecoveryCode == "") {
		httpx.WriteError(w, r, httpx.Validation(map[string]string{"code": "Enter the code from your app, or a recovery code."}))
		return
	}
	res, err := h.svc.LoginSecondFactor(r.Context(), req.Code, req.RecoveryCode, deviceCookie(r), client(r))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	setDeviceCookie(w, res.DeviceCookie)
	httpx.WriteJSON(w, http.StatusOK, newFullLoginJSON(res))
}

type previousLoginJSON struct {
	At string `json:"at"`
	IP string `json:"ip"`
}

// fullLoginJSON is a completed sign-in: /auth/login/totp's body, and
// sign_in in a re-enrolment's /onboarding/totp/confirm.
type fullLoginJSON struct {
	User          userJSON           `json:"user"`
	PreviousLogin *previousLoginJSON `json:"previous_login"`
	NewDevice     bool               `json:"new_device"`
}

func newFullLoginJSON(res FullLogin) fullLoginJSON {
	out := fullLoginJSON{User: userJSON{&res.User.CustomerID, res.User.FullName, res.User.Role, res.User.Status}, NewDevice: res.NewDevice}
	if !res.PreviousAt.IsZero() {
		out.PreviousLogin = &previousLoginJSON{res.PreviousAt.UTC().Format(time.RFC3339), res.PreviousIP.String()}
	}
	return out
}

// POST /api/auth/login/verify-email (pre-2FA, re-enrolment only) → 200 {next: "totp_setup"}
func (h *Handler) loginVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req verifyEmailRequest
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.LoginVerifyEmail(r.Context(), uuid.MustParse(req.ChallengeID), req.OTP); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Next string `json:"next"`
	}{"totp_setup"})
}

// GET /api/auth/me (onboarding, customer, staff) → 200 {user, auth_level, onboarding_step, idle_expires_at, absolute_expires_at}
func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	m, err := h.svc.Me(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	u := userJSON{FullName: m.FullName, Role: m.Role, Status: m.Status}
	if m.CustomerID != "" {
		u.CustomerID = &m.CustomerID
	}
	var step *string
	if m.OnboardingStep != "" {
		step = &m.OnboardingStep
	}
	var previous *previousLoginJSON
	if m.PreviousAt != "" {
		previous = &previousLoginJSON{m.PreviousAt, m.PreviousIP}
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		User              userJSON           `json:"user"`
		AuthLevel         session.Level      `json:"auth_level"`
		OnboardingStep    *string            `json:"onboarding_step"`
		PreviousLogin     *previousLoginJSON `json:"previous_login"`
		IdleExpiresAt     string             `json:"idle_expires_at"`
		AbsoluteExpiresAt string             `json:"absolute_expires_at"`
	}{u, m.AuthLevel, step, previous, m.IdleExpiresAt.UTC().Format(time.RFC3339), m.AbsoluteExpiry.UTC().Format(time.RFC3339)})
}

// decode reads and validates a JSON body, writing the error response itself.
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
