package api

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"securebank/internal/audit"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
)

// recorder appends security events; a failure is logged and never changes the response.
type recorder func(ctx context.Context, e audit.Event)

func (d Deps) recorder() recorder {
	if d.Audit == nil {
		return func(context.Context, audit.Event) {} // router tests without a database
	}
	return func(ctx context.Context, e audit.Event) {
		// Recorded even if the client has already hung up (that cancels the
		// request's context), so an early disconnect can't hide a refusal.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := d.Audit.Record(ctx, e); err != nil {
			slog.ErrorContext(ctx, "audit refused request", "error", err.Error())
		}
	}
}

func route(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
		return rc.RoutePattern()
	}
	return r.URL.Path
}

func denied(ctx context.Context, userID uuid.UUID, role string, r *http.Request, status int, code, reason string) audit.Event {
	e := audit.New(ctx, userID, role, audit.Security, "access_denied")
	e.TargetType, e.TargetID = "route", r.Method+" "+route(r)
	e.Details = map[string]string{"status": strconv.Itoa(status), "code": code, "reason": reason}
	return e
}

// crossOriginDenied audits a write the browser marked as cross-site (before the session is loaded).
func crossOriginDenied(record recorder) func(*http.Request) {
	return func(r *http.Request) {
		record(r.Context(), denied(r.Context(), uuid.Nil, "", r, http.StatusForbidden, "forbidden", "cross_origin"))
	}
}

// globalLimit is the global per-IP limit. It runs before the cross-origin and
// CSRF checks, so their audited refusals count towards it. It audits only its
// first refusal in a window, without an actor (no session is loaded yet).
func globalLimit(l *ratelimit.Limiter, record recorder) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if err := l.Allow(ctx, ratelimit.Global, httpx.ClientIP(ctx).String()); err != nil {
				var e *httpx.Error
				if errors.As(err, &e) && !e.Repeat {
					record(ctx, denied(ctx, uuid.Nil, "", r, e.Status, e.Code, e.Code))
				}
				httpx.WriteError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// cronDenied audits a call to the cron route without the right bearer.
func cronDenied(record recorder) func(*http.Request) {
	return func(r *http.Request) {
		record(r.Context(), denied(r.Context(), uuid.Nil, "", r, http.StatusUnauthorized, "unauthenticated", "bad_cron_secret"))
	}
}

// denials runs right after the session is loaded and audits every 4xx on a
// matched route as a security event, with the error code as the reason and the
// names (never the values) of invalid fields. Not recorded: an anonymous 401
// (every first page load would be one), a refusal the handler already recorded
// as a security event (one refusal, one event), and repeat rate-limit refusals
// in a window. Other 401s are stale_session (the cookie names a session that
// no longer exists) or wrong_level.
func denials(record recorder, s *session.Manager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			_, err := r.Cookie(session.CookieName)
			stale := err == nil && s.Token(ctx) == ""
			signedIn := s.Level(ctx) != session.Anonymous
			userID, role := s.UserUUID(ctx), s.Role(ctx) // before the handler, which may end the session

			r, sent := httpx.TrackError(r)
			watched, handlerRecorded := audit.WatchSecurity(r.Context())
			r = r.WithContext(watched)
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)

			status := ww.Status()
			if status < 400 || status >= 500 {
				return
			}
			e := sent()
			if e == nil { // not written through the envelope
				e = &httpx.Error{Status: status, Code: strconv.Itoa(status)}
			}
			reason := e.Code
			switch {
			case e.Repeat, handlerRecorded():
				return
			case status == http.StatusUnauthorized && stale:
				reason = "stale_session"
			case status == http.StatusUnauthorized && signedIn:
				reason = "wrong_level"
			case status == http.StatusUnauthorized:
				return
			}
			ev := denied(ctx, userID, role, r, status, e.Code, reason)
			if len(e.Fields) > 0 {
				ev.Details["fields"] = strings.Join(slices.Sorted(maps.Keys(e.Fields)), ",")
			}
			record(ctx, ev)
		})
	}
}
