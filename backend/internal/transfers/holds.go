package transfers

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"securebank/internal/audit"
	"securebank/internal/mail"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/money"
	"securebank/internal/platform/pagination"
	"securebank/internal/store"
)

// StepUpChecker checks a fresh authenticator code from the signed-in user (auth.Service).
type StepUpChecker interface {
	StepUp(ctx context.Context, code string) error
}

// Hold reasons: the fraud rules, checked in this order at confirmation; the first that matches holds the transfer.
const (
	HoldNewPayee      = "new_payee"       // payee activated less than 24 h ago and amount > ₹10,000
	HoldMostOfBalance = "most_of_balance" // amount > 80% of the balance and > ₹5,000
	HoldNewDevice     = "new_device"      // a new-device sign-in in the last hour and amount > ₹5,000
)

const (
	newPayeeWindow              = 24 * time.Hour
	newPayeeAmount  money.Paise = 10_000_00
	largeAmount     money.Paise = 5_000_00
	newDeviceWindow             = time.Hour
	maxRejectReason             = 500 // runes
)

var errNeedReason = httpx.Validation(map[string]string{"reason": "Give a reason (up to 500 characters)."})

// holdReason runs the fraud rules on a transfer that passed every re-check,
// with src (the payer's account) locked.
func (s *Service) holdReason(ctx context.Context, q *store.Queries, t store.Transfer, src store.Account) (string, error) {
	amount, now := money.Paise(t.AmountPaise), s.Now()
	if amount > newPayeeAmount {
		activeAt, err := q.PayeeActiveAt(ctx, t.PayeeID.UUID)
		if err != nil {
			return "", err
		}
		if now.Sub(activeAt.Time) < newPayeeWindow {
			return HoldNewPayee, nil
		}
	}
	if amount <= largeAmount {
		return "", nil
	}
	if overEightyPercent(amount, money.Paise(src.BalancePaise)) {
		return HoldMostOfBalance, nil
	}
	recent, err := q.NewDeviceSince(ctx, store.NewDeviceSinceParams{UserID: t.InitiatedBy, Since: ts(now.Add(-newDeviceWindow))})
	if err != nil {
		return "", err
	}
	if recent {
		return HoldNewDevice, nil
	}
	return "", nil
}

// overEightyPercent: amount > 80% of balance, in integers (5 × amount > 4 × balance).
// A balance of 5 × amount or more never qualifies, so 4 × balance can't overflow;
// amount is at most 9,999,999.99 (the API pattern), so 5 × amount can't either.
func overEightyPercent(amount, balance money.Paise) bool {
	return balance < 5*amount && 4*balance < 5*amount
}

// reasonText is a refusal's message for the audit log and emails: the field
// message when there is one ("Your balance doesn't cover this amount.").
func reasonText(e *httpx.Error) string {
	for _, m := range e.Fields {
		return m
	}
	return e.Message
}

// ---- the manager's queue ----

// HeldItem is a row of the held-transfers queue.
type HeldItem struct {
	ID         uuid.UUID
	Reference  string
	CustomerID string
	Amount     money.Paise
	HoldReason string
	CreatedAt  time.Time
}

// Held lists held transfers, oldest first. Managers only (route).
func (s *Service) Held(ctx context.Context, cursor string, limit int) ([]HeldItem, string, error) {
	at, id, ok, err := pagination.Decode(cursor)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		at, id = time.Unix(0, 0), uuid.Nil
	}
	rows, err := store.New(s.Pool).ListHeldTransfers(ctx, store.ListHeldTransfersParams{AfterAt: ts(at), AfterID: id,
		MaxRows: int32(limit + 1)}) //nolint:gosec // limit is 1..50
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = pagination.Encode(rows[limit-1].CreatedAt.Time, rows[limit-1].ID)
	}
	out := make([]HeldItem, 0, len(rows))
	for _, r := range rows {
		out = append(out, HeldItem{r.ID, r.Reference, r.CustomerID, money.Paise(r.AmountPaise), r.HoldReason.String, r.CreatedAt.Time})
	}
	return out, next, nil
}

// held checks that the transfer exists (404) and is held (409) before a
// decision, so a mistyped ID doesn't cost an authenticator code.
func (s *Service) held(ctx context.Context, id uuid.UUID) error {
	t, err := store.New(s.Pool).GetCustomerTransfer(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	if t.Status != "held" {
		return errWrongState
	}
	return nil
}

// Release sends a held transfer, with a fresh authenticator code from the
// manager. It goes through the same locked re-check as a confirmation, so it
// fails (and the customer is told) if the balance or a status changed while
// it waited. Result.Status is "completed" or "failed".
func (s *Service) Release(ctx context.Context, id uuid.UUID, totpCode string) (Result, error) {
	if err := s.held(ctx, id); err != nil {
		return Result{}, err
	}
	if err := s.StepUp.StepUp(ctx, totpCode); err != nil {
		return Result{}, err
	}
	manager := s.Sessions.UserUUID(ctx)
	var r Result
	var t store.Transfer
	err := db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		var err error
		t, err = q.LockHeldTransfer(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errWrongState // decided meanwhile
		}
		if err != nil {
			return err
		}
		r, err = s.Settle(ctx, q, t, manager, "manager", true)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	if r.Status == "completed" {
		s.alert(ctx, t, r.NewBalance)
	} else {
		s.tell(ctx, t, mail.TransferFailed)
	}
	r.Failure = nil // the release itself succeeded; the transfer's outcome is in Status
	return r, nil
}

// Reject closes a held transfer without moving money. The reason goes into
// the audit log only.
func (s *Service) Reject(ctx context.Context, id uuid.UUID, rejectReason string) error {
	why := strings.TrimSpace(rejectReason)
	if why == "" || len([]rune(why)) > maxRejectReason {
		return errNeedReason
	}
	if err := s.held(ctx, id); err != nil {
		return err
	}
	var t store.Transfer
	err := db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		var err error
		t, err = q.RejectHeldTransfer(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errWrongState // decided meanwhile
		}
		if err != nil {
			return err
		}
		e := s.event(ctx, s.Sessions.UserUUID(ctx), t, "rejected", map[string]string{"reason": why})
		e.ActorRole = "manager"
		return audit.Append(ctx, q, s.AuditKey, e)
	})
	if err != nil {
		return err
	}
	s.tell(ctx, t, mail.TransferRejected)
	return nil
}

// tell emails the customer about a hold or its outcome; a failed email never
// undoes the change.
func (s *Service) tell(ctx context.Context, t store.Transfer, tmpl mail.Template) {
	u, err := store.New(s.Pool).GetUserByID(ctx, t.InitiatedBy)
	if err == nil {
		err = s.Mailer.Send(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}, tmpl, u.Email,
			map[string]string{"Name": u.FullName, "Amount": money.Paise(t.AmountPaise).String(), "Reference": t.Reference})
	}
	if err != nil {
		slog.ErrorContext(ctx, "send held transfer decision", "template", string(tmpl), "error", err.Error())
	}
}
