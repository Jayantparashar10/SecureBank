// Package ratelimit counts requests in Postgres, so limits hold across every
// serverless instance (an in-memory limiter would reset per instance).
package ratelimit

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/httpx"
	"securebank/internal/store"
)

// Policy is a named limit: at most Limit hits per Window for one subject.
type Policy struct {
	Name   string
	Limit  int32
	Window time.Duration
}

// The limits. Global runs on every route; each other policy is applied on its
// own route. The "5 OTP emails per user per hour" limit lives in package otp,
// counted from otp_challenges in the transaction that issues the code.
var (
	Global         = Policy{Name: "global", Limit: 300, Window: time.Minute}      // per IP
	Login          = Policy{Name: "login", Limit: 20, Window: 15 * time.Minute}   // per IP
	Register       = Policy{Name: "register", Limit: 5, Window: time.Hour}        // per IP
	ForgotPassword = Policy{Name: "forgot_password", Limit: 3, Window: time.Hour} // per customer ID
	PayeeLookup    = Policy{Name: "payee_lookup", Limit: 10, Window: time.Hour}   // per user
)

// Policies lists every policy, for tests and documentation.
var Policies = []Policy{Global, Login, Register, ForgotPassword, PayeeLookup}

// Limiter checks policies against the rate_limits table.
type Limiter struct {
	q   *store.Queries
	now func() time.Time // replaced in tests
}

// New returns a Limiter backed by pool.
func New(pool *pgxpool.Pool) *Limiter {
	return &Limiter{q: store.New(pool), now: time.Now}
}

// Allow counts one hit for subject under p. It returns nil while the subject is
// within the limit, a 429 *httpx.Error (with Retry-After) once it is over, or
// a database error. subject must already be validated or bounded (an IP, a
// user ID, a customer ID that passed its regex), since it becomes part of the key.
//
// Windows are fixed and aligned to UTC (e.g. 10:00–10:15), so a burst at a
// boundary can reach twice the limit.
func (l *Limiter) Allow(ctx context.Context, p Policy, subject string) error {
	now := l.now().UTC()
	start := now.Truncate(p.Window)
	count, err := l.q.HitRateLimit(ctx, store.HitRateLimitParams{
		Key:         p.Name + ":" + subject,
		WindowStart: pgtype.Timestamptz{Time: start, Valid: true},
	})
	if err != nil {
		return err
	}
	if count <= p.Limit {
		return nil
	}
	e := httpx.RateLimited(start.Add(p.Window).Sub(now))
	e.Repeat = count > p.Limit+1 // only the first refusal in a window is audited, so a flood can't flood the audit log
	return e
}

// PerIP applies p to each client IP (as found by httpx.RealIP).
func (l *Limiter) PerIP(p Policy) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := l.Allow(r.Context(), p, httpx.ClientIP(r.Context()).String()); err != nil {
				httpx.WriteError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
