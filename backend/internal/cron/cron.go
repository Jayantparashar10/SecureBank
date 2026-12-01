// Package cron is the daily cleanup: GET /api/internal/cron/cleanup,
// called by Vercel's cron with Authorization: Bearer <CRON_SECRET>.
//
// Every step only touches rows that are already stale, so running it twice
// (Vercel may deliver a run twice, or skip one) changes nothing the second time.
package cron

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/store"
	"securebank/internal/transfers"
)

// Service runs the cleanup.
type Service struct {
	Pool      *pgxpool.Pool
	AuditKey  []byte
	Transfers *transfers.Service // expires stale drafts with their audit entries
	Now       func() time.Time
}

func New(pool *pgxpool.Pool, auditKey []byte, t *transfers.Service) *Service {
	return &Service{Pool: pool, AuditKey: auditKey, Transfers: t, Now: time.Now}
}

// Result is the endpoint's response: what was expired, what was deleted,
// and whether the ledger reconciled.
type Result struct {
	Expired          Expired `json:"expired"`
	Deleted          Deleted `json:"deleted"`
	ReconciliationOK bool    `json:"reconciliation_ok"`
}

type Expired struct {
	Transfers     int   `json:"transfers"`
	StaffRequests int64 `json:"staff_requests"`
}

type Deleted struct {
	Sessions      int64 `json:"sessions"`
	UserSessions  int64 `json:"user_sessions"`
	OTPChallenges int64 `json:"otp_challenges"`
	PayeeLookups  int64 `json:"payee_lookups"`
	RateLimits    int64 `json:"rate_limits"`
}

// Run expires stale transfers and staff requests, deletes expired sessions,
// codes, lookup tokens and ended rate-limit windows, then reconciles the
// ledger. A mismatch is logged and recorded as a security event.
func (s *Service) Run(ctx context.Context) (Result, error) {
	var r Result
	var err error
	if r.Expired.Transfers, err = s.Transfers.ExpireStale(ctx); err != nil {
		return r, err
	}
	q := store.New(s.Pool)
	for _, step := range []struct {
		n   *int64
		run func(context.Context) (int64, error)
	}{
		{&r.Expired.StaffRequests, q.ExpireStaleStaffRequests},
		{&r.Deleted.Sessions, q.DeleteExpiredSessions}, // before the orphan mappings, which it creates
		{&r.Deleted.UserSessions, q.DeleteOrphanUserSessions},
		{&r.Deleted.OTPChallenges, q.DeleteOldOTPChallenges},
		{&r.Deleted.PayeeLookups, q.DeleteExpiredPayeeLookups},
		{&r.Deleted.RateLimits, func(ctx context.Context) (int64, error) {
			return q.DeleteOldRateLimits(ctx, pgtype.Timestamptz{Time: s.Now().Add(-longestWindow()), Valid: true})
		}},
	} {
		if *step.n, err = step.run(ctx); err != nil {
			return r, err
		}
	}

	report, err := accounts.Reconcile(ctx, q)
	if err != nil {
		return r, err
	}
	if r.ReconciliationOK = report.OK(); !r.ReconciliationOK {
		slog.ErrorContext(ctx, "ledger out of balance", "accounts", len(report.Accounts), "transfers", len(report.Transfers))
		e := audit.New(ctx, uuid.Nil, "cron", audit.Security, "ledger_mismatch")
		e.Details = map[string]string{"accounts": strconv.Itoa(len(report.Accounts)), "transfers": strconv.Itoa(len(report.Transfers))}
		if err := audit.Record(ctx, s.Pool, s.AuditKey, e); err != nil {
			return r, err
		}
	}
	slog.InfoContext(ctx, "cron cleanup",
		"expired_transfers", r.Expired.Transfers, "expired_staff_requests", r.Expired.StaffRequests,
		"deleted_sessions", r.Deleted.Sessions, "deleted_user_sessions", r.Deleted.UserSessions,
		"deleted_otp_challenges", r.Deleted.OTPChallenges, "deleted_payee_lookups", r.Deleted.PayeeLookups,
		"deleted_rate_limits", r.Deleted.RateLimits, "reconciliation_ok", r.ReconciliationOK)
	return r, nil
}

// longestWindow is the longest rate-limit window: a window that started
// longer ago than this has ended under every policy.
func longestWindow() time.Duration {
	var longest time.Duration
	for _, p := range ratelimit.Policies {
		longest = max(longest, p.Window)
	}
	return longest
}
