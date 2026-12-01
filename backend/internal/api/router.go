// Package api wires the HTTP routes. Every route lives under /api because
// Vercel forwards the full path to this service.
package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/auth"
	"securebank/internal/cron"
	"securebank/internal/kyc"
	"securebank/internal/notify"
	"securebank/internal/payees"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/staff"
	"securebank/internal/transfers"
)

// Deps are the services the routes need.
type Deps struct {
	Sessions   *session.Manager
	Limiter    *ratelimit.Limiter
	Auth       *auth.Handler
	KYC        *kyc.Handler
	Staff      *staff.Handler
	Payees     *payees.Handler
	Transfers  *transfers.Handler
	Accounts   *accounts.Handler
	Notify     *notify.Handler
	Audit      *audit.Handler // also records refused requests; nil only in router tests
	Cron       *cron.Service  // nil only in router tests
	CronSecret string
}

// NewRouter returns the service's root handler. trustForwarded is true behind
// Vercel, where X-Forwarded-For carries the real client IP.
func NewRouter(trustForwarded bool, d Deps) http.Handler {
	r := chi.NewRouter()
	r.Use(
		httpx.RealIP(trustForwarded),
		httpx.RequestID,
		httpx.AccessLog,
		httpx.Recover,
		httpx.SecurityHeaders,
	)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { httpx.WriteError(w, r, httpx.ErrNotFound) })
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) { httpx.WriteError(w, r, httpx.ErrMethodNotAllowed) })

	r.Route("/api", func(r chi.Router) {
		r.Get("/health", health) // no limit, no session: never touches the database

		// The global per-IP limit runs before the cross-origin and CSRF checks:
		// their refusals are audited, so they must count towards it too.
		// Per-route limits are added on their routes.
		record := d.recorder()
		global := globalLimit(d.Limiter, record)
		// Shared by every group that has a session.
		sessionSteps := []func(http.Handler) http.Handler{
			d.Sessions.LoadAndSave,
			denials(record, d.Sessions), // audits refusals from CSRF and the access-level checks
			d.Sessions.CSRF,
			// the access level is checked per route (RequireLevel)
		}

		// The KYC upload: multipart, with a 4 MB + 64 KB body limit instead of 64 KB.
		r.Group(func(r chi.Router) {
			r.Use(httpx.LimitBody(kyc.BodyLimit), global, httpx.CrossOriginWith(crossOriginDenied(record)))
			r.Use(sessionSteps...)
			r.With(d.Sessions.RequireLevel(session.Onboarding), d.Auth.RequireOnboardingStep(auth.StepKYC)).
				Post("/onboarding/kyc", d.KYC.Upload)
		})

		// JSON routes.
		r.Group(func(r chi.Router) {
			r.Use(
				httpx.LimitBody(httpx.JSONBodyLimit),
				global,
				httpx.CrossOriginWith(crossOriginDenied(record)),
			)
			if d.Cron != nil {
				// No session; the bearer is the access check.
				cron.NewHandler(d.Cron, d.CronSecret, cronDenied(record)).Routes(r)
			}

			r.Group(func(r chi.Router) {
				r.Use(sessionSteps...)
				d.Sessions.Routes(r)
				d.Auth.Routes(r)
				d.Staff.Routes(r)
				d.Payees.Routes(r)
				d.Transfers.Routes(r)
				d.Accounts.Routes(r)
				d.Notify.Routes(r)
				if d.Audit != nil {
					d.Audit.Routes(r)
				}
				r.With(d.Sessions.RequireLevel(session.Full), d.Sessions.RequireRole("support", "manager")).
					Get("/staff/kyc/{kyc_id}/document", d.KYC.Download)
			})
		})
	})
	return r
}

// health reports only that the service is up: no version, build or stack details.
func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}
