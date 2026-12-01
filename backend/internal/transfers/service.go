// Package transfers moves money between customers: a draft checked
// against the limits, the PIN, an email code bound to the exact transfer,
// then a confirmation that re-checks everything under the account locks
// before the ledger posts it.
package transfers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/mail"
	"securebank/internal/otp"
	"securebank/internal/payees"
	"securebank/internal/pin"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/money"
	"securebank/internal/session"
	"securebank/internal/store"
)

// Limits are the policy values. Tests may raise them.
type Limits struct {
	PerTransfer money.Paise
	Daily       money.Paise // per India calendar day
	Hourly      int         // per rolling hour
}

// DefaultLimits: ₹25,000 per transfer, ₹50,000 per day, 5 per hour.
var DefaultLimits = Limits{PerTransfer: 25_000_00, Daily: 50_000_00, Hourly: 5}

const draftLifetime = 10 * time.Minute // a draft untouched this long expires

var ist = time.FixedZone("IST", 5*3600+1800)

var (
	errAmount       = httpx.Validation(map[string]string{"amount": "Enter an amount from 0.01 to 25000.00."})
	errBalance      = httpx.Validation(map[string]string{"amount": "Your balance doesn't cover this amount."})
	errDaily        = httpx.Validation(map[string]string{"amount": "This would go over your daily limit of ₹50,000.00."})
	errSource       = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This account can't send money right now."}
	errDestination  = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This payee's account can't receive money right now."}
	errKeyReused    = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This Idempotency-Key was already used for a different transfer."}
	errWrongState   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This transfer can't do that now. Check its status."}
	errExpired      = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This transfer expired. Start a new one."}
	errBadCode      = httpx.Validation(map[string]string{"otp": "That code is incorrect or has expired."})
	errCodeLocked   = &httpx.Error{Status: http.StatusLocked, Code: "locked", Message: "Too many wrong codes. Request a new code."}
	errPINLockedNow = &httpx.Error{Status: http.StatusLocked, Code: "locked", Message: "Your Transaction PIN is locked after 3 wrong tries, so this transfer was cancelled. Reset your PIN in Settings."}
)

// Deps are the service's collaborators.
type Deps struct {
	Pool     *pgxpool.Pool
	Sessions *session.Manager
	PINs     *pin.Service
	OTP      *otp.Service
	Payees   *payees.Service
	Mailer   otp.Mailer
	StepUp   StepUpChecker // a manager's fresh authenticator code to release a hold
	AuditKey []byte
	Limits   Limits           // zero: DefaultLimits
	Now      func() time.Time // nil: time.Now
}

// Service runs the transfer state machine.
type Service struct{ Deps }

// New returns the transfer service.
func New(d Deps) *Service {
	if d.Limits == (Limits{}) {
		d.Limits = DefaultLimits
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Service{d}
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

// event is an audit entry for a transfer reaching status.
func (s *Service) event(ctx context.Context, actor uuid.UUID, t store.Transfer, status string, details map[string]string) audit.Event {
	e := audit.New(ctx, actor, "customer", audit.Money, "transfer_"+status)
	e.TargetType, e.TargetID = "transfers", t.ID.String()
	if details == nil {
		details = map[string]string{}
	}
	details["reference"], details["amount"] = t.Reference, money.Paise(t.AmountPaise).String()
	e.Details = details
	return e
}

// ---- create ----

// Draft is POST /transfers.
type Draft struct {
	FromAccountID uuid.UUID
	PayeeID       uuid.UUID
	Amount        string
	Remark        string
}

// Summary describes a transfer for the customer.
type Summary struct {
	Transfer    store.Transfer
	FromMasked  string
	PayeeMasked string
}

// counts is what counts towards the limits now: today's total (India day)
// and the rolling hour, excluding one transfer (uuid.Nil: none).
func (s *Service) counts(ctx context.Context, q *store.Queries, userID, exclude uuid.UUID) (store.TransferUsageRow, time.Time, error) {
	now := s.Now()
	y, m, d := now.In(ist).Date()
	u, err := q.TransferUsage(ctx, store.TransferUsageParams{DayStart: ts(time.Date(y, m, d, 0, 0, 0, 0, ist)),
		HourAgo: ts(now.Add(-time.Hour)), UserID: userID, ExcludeID: exclude})
	return u, now, err
}

// usage checks the daily and hourly limits for adding amount (excluding the
// transfer itself, when re-checking at confirmation).
func (s *Service) usage(ctx context.Context, q *store.Queries, userID, exclude uuid.UUID, amount money.Paise) error {
	u, now, err := s.counts(ctx, q, userID, exclude)
	if err != nil {
		return err
	}
	if int(u.HourCount) >= s.Limits.Hourly {
		return httpx.RateLimited(u.OldestInHour.Time.Add(time.Hour).Sub(now))
	}
	if total, err := money.CheckedAdd(money.Paise(u.DayTotal), amount); err != nil || total > s.Limits.Daily {
		return errDaily
	}
	return nil
}

// LimitUsage is GET /limits: the policy and how much of it is used. The
// remaining amount and the percentage are computed here, so the browser never
// does arithmetic on money.
type LimitUsage struct {
	PerTransfer, Daily, UsedToday, DailyRemaining money.Paise
	DailyUsedPercent                              int // 0–100, rounded down
	TransfersThisHour, HourlyMax                  int
}

// Usage reports the limits exactly as a new transfer is checked against them.
func (s *Service) Usage(ctx context.Context, userID uuid.UUID) (LimitUsage, error) {
	u, _, err := s.counts(ctx, store.New(s.Pool), userID, uuid.Nil)
	if err != nil {
		return LimitUsage{}, err
	}
	used := money.Paise(u.DayTotal)
	out := LimitUsage{PerTransfer: s.Limits.PerTransfer, Daily: s.Limits.Daily, UsedToday: used,
		TransfersThisHour: int(u.HourCount), HourlyMax: s.Limits.Hourly, DailyUsedPercent: 100}
	// A released hold skips the limits, so today's total can pass the daily limit.
	if used < s.Limits.Daily {
		out.DailyRemaining = s.Limits.Daily - used
		out.DailyUsedPercent = int(used * 100 / s.Limits.Daily)
	}
	return out, nil
}

// Create checks the draft and records it as awaiting_pin. A repeated
// Idempotency-Key with the same draft returns the existing transfer; with a
// different draft, 409.
func (s *Service) Create(ctx context.Context, key uuid.UUID, d Draft) (Summary, error) {
	amount, err := money.Parse(d.Amount)
	if err != nil || amount <= 0 || amount > s.Limits.PerTransfer {
		return Summary{}, errAmount
	}
	userID := s.Sessions.UserUUID(ctx)
	owner := uuid.NullUUID{UUID: userID, Valid: true}
	var out Summary
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		if existing, err := q.GetTransferByKey(ctx, store.GetTransferByKeyParams{InitiatedBy: userID, IdempotencyKey: uuid.NullUUID{UUID: key, Valid: true}}); err == nil {
			return s.replay(ctx, q, existing, d, amount, &out)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		src, err := q.GetUserAccount(ctx, store.GetUserAccountParams{ID: d.FromAccountID, UserID: owner})
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.ErrNotFound
		}
		if err != nil {
			return err
		}
		if src.Status != "active" {
			return errSource
		}
		destID, err := s.Payees.ForTransfer(ctx, q, userID, d.PayeeID)
		if err != nil {
			return err
		}
		dest, err := q.GetPayeeAccount(ctx, destID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errDestination
		}
		if err != nil {
			return err
		}
		if money.Paise(src.BalancePaise) < amount {
			return errBalance
		}
		if err := s.usage(ctx, q, userID, uuid.Nil, amount); err != nil {
			return err
		}
		for range 5 {
			t, err := q.InsertTransfer(ctx, store.InsertTransferParams{Reference: accounts.NewReference(), FromAccountID: src.ID, ToAccountID: dest.ID,
				PayeeID: uuid.NullUUID{UUID: d.PayeeID, Valid: true}, InitiatedBy: userID, AmountPaise: int64(amount), Remark: d.Remark,
				IdempotencyKey: uuid.NullUUID{UUID: key, Valid: true}, ExpiresAt: ts(s.Now().Add(draftLifetime))})
			if errors.Is(err, pgx.ErrNoRows) {
				// A simultaneous request with the same key won, or the reference clashed.
				if existing, gerr := q.GetTransferByKey(ctx, store.GetTransferByKeyParams{InitiatedBy: userID, IdempotencyKey: uuid.NullUUID{UUID: key, Valid: true}}); gerr == nil {
					return s.replay(ctx, q, existing, d, amount, &out)
				}
				continue
			}
			if err != nil {
				return err
			}
			out = Summary{t, accounts.Mask(src.AccountNumber), accounts.MaskName(dest.FullName)}
			return audit.Append(ctx, q, s.AuditKey, s.event(ctx, userID, t, t.Status, nil))
		}
		return errors.New("transfers: no free reference")
	})
	return out, err
}

func (s *Service) replay(ctx context.Context, q *store.Queries, t store.Transfer, d Draft, amount money.Paise, out *Summary) error {
	if t.FromAccountID != d.FromAccountID || !t.PayeeID.Valid || t.PayeeID.UUID != d.PayeeID || t.AmountPaise != int64(amount) || t.Remark != d.Remark {
		return errKeyReused
	}
	sum, err := s.summary(ctx, q, t)
	*out = sum
	return err
}

func (s *Service) summary(ctx context.Context, q *store.Queries, t store.Transfer) (Summary, error) {
	src, err := q.GetAccount(ctx, t.FromAccountID)
	if err != nil {
		return Summary{}, err
	}
	dest, err := q.PayeeAccountName(ctx, t.ToAccountID)
	if err != nil {
		return Summary{}, err
	}
	return Summary{t, accounts.Mask(src.AccountNumber), accounts.MaskName(dest)}, nil
}

// ---- loading and expiry ----

// own loads the caller's transfer and expires it if its draft ran out.
func (s *Service) own(ctx context.Context, id uuid.UUID, want string) (store.Transfer, error) {
	userID := s.Sessions.UserUUID(ctx)
	t, err := store.New(s.Pool).GetOwnTransfer(ctx, store.GetOwnTransferParams{ID: id, InitiatedBy: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return t, httpx.ErrNotFound
	}
	if err != nil {
		return t, err
	}
	if t.Status != want {
		return t, errWrongState
	}
	if !s.Now().Before(t.ExpiresAt.Time) {
		err := db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
			if n, err := q.ExpireTransfer(ctx, store.ExpireTransferParams{ID: t.ID, Now: ts(s.Now())}); err != nil || n == 0 {
				return err
			}
			return audit.Append(ctx, q, s.AuditKey, s.event(ctx, userID, t, "expired", nil))
		})
		if err != nil {
			return t, err
		}
		return t, errExpired
	}
	return t, nil
}

// ExpireStale expires every draft past its expiry that no customer step has
// touched (for the cleanup cron job), each in its own transaction with the same
// audit entry as the on-access expiry, actor "cron". Returns how many it expired.
func (s *Service) ExpireStale(ctx context.Context) (int, error) {
	stale, err := store.New(s.Pool).ListStaleTransfers(ctx, ts(s.Now()))
	if err != nil {
		return 0, err
	}
	expired := 0
	for _, t := range stale {
		done := false
		err := db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
			n, err := q.ExpireTransfer(ctx, store.ExpireTransferParams{ID: t.ID, Now: ts(s.Now())})
			if err != nil || n == 0 { // a customer step got there first
				return err
			}
			e := s.event(ctx, uuid.Nil, t, "expired", nil)
			e.ActorRole, done = "cron", true
			return audit.Append(ctx, q, s.AuditKey, e)
		})
		if err != nil {
			return expired, err
		}
		if done {
			expired++
		}
	}
	return expired, nil
}

// binding ties the transfer code to this transfer's ID, accounts and amount.
func binding(t store.Transfer) string {
	return strings.Join([]string{"transfer", t.ID.String(), t.FromAccountID.String(), t.ToAccountID.String(), money.Paise(t.AmountPaise).String()}, ":")
}

// ---- PIN and code ----

// SubmitPIN checks the Transaction PIN, moves the transfer to awaiting_otp
// and emails the code. The third wrong PIN locks the PIN and cancels the transfer.
func (s *Service) SubmitPIN(ctx context.Context, id uuid.UUID, pinCode string) (otp.Challenge, error) {
	t, err := s.own(ctx, id, "awaiting_pin")
	if err != nil {
		return otp.Challenge{}, err
	}
	userID := t.InitiatedBy
	switch err := s.PINs.Verify(ctx, userID, pinCode); {
	case errors.Is(err, pin.ErrLocked):
		if cerr := s.cancel(ctx, t, "pin_locked"); cerr != nil {
			return otp.Challenge{}, cerr
		}
		return otp.Challenge{}, errPINLockedNow
	case err != nil:
		return otp.Challenge{}, err // 422 naming the attempts left
	}
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		n, err := q.AdvanceTransfer(ctx, store.AdvanceTransferParams{ToStatus: "awaiting_otp", ExpiresAt: ts(s.Now().Add(draftLifetime)), ID: t.ID, FromStatus: "awaiting_pin"})
		if err != nil {
			return err
		}
		if n == 0 {
			return errWrongState // a simultaneous PIN submission won
		}
		return audit.Append(ctx, q, s.AuditKey, s.event(ctx, userID, t, "awaiting_otp", nil))
	})
	if err != nil {
		return otp.Challenge{}, err
	}
	return s.sendCode(ctx, t)
}

// ResendOTP emails a new code (the older one stops working); the OTP's own
// 60 s spacing and 5-per-hour limit apply.
func (s *Service) ResendOTP(ctx context.Context, id uuid.UUID) (otp.Challenge, error) {
	t, err := s.own(ctx, id, "awaiting_otp")
	if err != nil {
		return otp.Challenge{}, err
	}
	ch, err := s.sendCode(ctx, t)
	if err != nil {
		return ch, err
	}
	// A new code gives the draft another 10 minutes, as the PIN step does.
	n, err := store.New(s.Pool).AdvanceTransfer(ctx, store.AdvanceTransferParams{ToStatus: "awaiting_otp",
		ExpiresAt: ts(s.Now().Add(draftLifetime)), ID: t.ID, FromStatus: "awaiting_otp"})
	if err == nil && n == 0 {
		err = errWrongState // confirmed or cancelled meanwhile
	}
	return ch, err
}

func (s *Service) sendCode(ctx context.Context, t store.Transfer) (otp.Challenge, error) {
	q := store.New(s.Pool)
	u, err := q.GetUserByID(ctx, t.InitiatedBy)
	if err != nil {
		return otp.Challenge{}, err
	}
	payee, err := q.PayeeAccountName(ctx, t.ToAccountID)
	if err != nil {
		return otp.Challenge{}, err
	}
	return s.OTP.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName}, otp.Transfer, binding(t),
		map[string]string{"Amount": money.Paise(t.AmountPaise).String(), "Payee": accounts.MaskName(payee), "Reference": t.Reference})
}

// ---- confirm ----

// Result is what a confirmation did.
type Result struct {
	Status     string // completed, held or failed
	Reference  string
	NewBalance money.Paise
	Failure    error // why it failed (the transfer is now "failed")
}

// Confirm verifies the code, then re-checks and posts the transfer.
func (s *Service) Confirm(ctx context.Context, id, challengeID uuid.UUID, code string) (Result, error) {
	t, err := s.own(ctx, id, "awaiting_otp")
	if err != nil {
		return Result{}, err
	}
	switch err := s.OTP.Verify(ctx, challengeID, t.InitiatedBy, otp.Transfer, binding(t), code); {
	case errors.Is(err, otp.ErrLocked):
		return Result{}, errCodeLocked
	case errors.Is(err, otp.ErrInvalid):
		return Result{}, errBadCode
	case err != nil:
		return Result{}, err
	}
	var r Result
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		locked, err := q.LockOwnTransfer(ctx, store.LockOwnTransferParams{ID: t.ID, InitiatedBy: t.InitiatedBy, Status: "awaiting_otp"})
		if errors.Is(err, pgx.ErrNoRows) {
			return errWrongState // confirmed or cancelled meanwhile
		}
		if err != nil {
			return err
		}
		r, err = s.Settle(ctx, q, locked, t.InitiatedBy, "customer", false)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	switch r.Status {
	case "completed":
		s.alert(ctx, t, r.NewBalance)
	case "held":
		s.tell(ctx, t, mail.TransferHeld)
	}
	if r.Failure != nil {
		return r, r.Failure
	}
	return r, nil
}

// Settle is the locked part of a confirmation, in the caller's transaction
// with the transfer row locked: it locks both accounts, re-checks payee,
// statuses, limits and balance (they may have changed since the draft), runs
// the fraud rules, and then holds, fails or completes the transfer. Every
// outcome is committed and audited; Result.Failure says why a transfer failed.
//
// A manager's release (release = true) skips the fraud rules, which the
// manager has just overruled, and the limits, which have counted the transfer
// since it was held. Payee, statuses and balance are re-checked, so a release
// can still fail.
func (s *Service) Settle(ctx context.Context, q *store.Queries, t store.Transfer, actor uuid.UUID, actorRole string, release bool) (Result, error) {
	r := Result{Reference: t.Reference}
	src, dest, err := accounts.LockPair(ctx, q, t.FromAccountID, t.ToAccountID)
	if err != nil {
		return r, err
	}
	amount := money.Paise(t.AmountPaise)
	var failure error
	_, perr := s.Payees.ForTransfer(ctx, q, t.InitiatedBy, t.PayeeID.UUID) // removed meanwhile?
	switch {
	case perr != nil:
		failure = perr
	case src.Status != "active" || src.UserID.UUID != t.InitiatedBy:
		failure = errSource
	case dest.Status != "active":
		failure = errDestination
	case money.Paise(src.BalancePaise) < amount:
		failure = errBalance
	case !release:
		failure = s.usage(ctx, q, t.InitiatedBy, t.ID, amount)
	}
	var he *httpx.Error
	if failure != nil && !errors.As(failure, &he) {
		return r, failure // a database error, not a refusal
	}

	reason := ""
	if failure == nil && !release {
		if reason, err = s.holdReason(ctx, q, t, src); err != nil {
			return r, err
		}
	}
	status, hold, completed := "completed", pgtype.Text{}, pgtype.Timestamptz{}
	details := map[string]string{}
	if release {
		details["decision"] = "released"
	}
	switch {
	case failure != nil:
		status = "failed"
		details["reason"] = reasonText(he)
	case reason != "":
		status, hold = "held", pgtype.Text{String: reason, Valid: true}
		details["hold_reason"] = reason
	default:
		completed = ts(s.Now())
	}
	if err := q.FinishTransfer(ctx, store.FinishTransferParams{Status: status, HoldReason: hold, CompletedAt: completed, DecidedAt: ts(s.Now()), ID: t.ID}); err != nil {
		return r, err
	}
	r.Status, r.Failure, r.NewBalance = status, failure, money.Paise(src.BalancePaise)
	if status == "completed" {
		t.Status = "completed"
		if err := accounts.Post(ctx, q, t); err != nil {
			return r, err
		}
		r.NewBalance -= amount
	}
	e := s.event(ctx, actor, t, status, details)
	e.ActorRole = actorRole
	return r, audit.Append(ctx, q, s.AuditKey, e)
}

// alert emails the debit and credit after commit; a failed email never undoes the transfer.
func (s *Service) alert(ctx context.Context, t store.Transfer, payerBalance money.Paise) {
	q := store.New(s.Pool)
	amount := money.Paise(t.AmountPaise).String()
	send := func(userID uuid.UUID, tmpl mail.Template, account string, balance money.Paise) {
		u, err := q.GetUserByID(ctx, userID)
		if err == nil {
			err = s.Mailer.Send(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}, tmpl, u.Email, map[string]string{"Name": u.FullName,
				"Amount": amount, "Account": account, "Reference": t.Reference, "Balance": balance.String()})
		}
		if err != nil {
			slog.ErrorContext(ctx, "send transfer alert", "template", string(tmpl), "error", err.Error())
		}
	}
	src, err1 := q.GetAccount(ctx, t.FromAccountID)
	dest, err2 := q.GetAccount(ctx, t.ToAccountID)
	if err1 != nil || err2 != nil {
		slog.ErrorContext(ctx, "load accounts for transfer alert")
		return
	}
	send(t.InitiatedBy, mail.DebitAlert, accounts.Mask(src.AccountNumber), payerBalance)
	send(dest.UserID.UUID, mail.CreditAlert, accounts.Mask(dest.AccountNumber), money.Paise(dest.BalancePaise))
}

// ---- cancel and view ----

func (s *Service) cancel(ctx context.Context, t store.Transfer, reason string) error {
	return db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		n, err := q.CancelTransfer(ctx, store.CancelTransferParams{ID: t.ID, InitiatedBy: t.InitiatedBy})
		if err != nil {
			return err
		}
		if n == 0 {
			return errWrongState
		}
		return audit.Append(ctx, q, s.AuditKey, s.event(ctx, t.InitiatedBy, t, "cancelled", map[string]string{"reason": reason}))
	})
}

// Cancel stops a transfer that is still waiting for the PIN or the code.
func (s *Service) Cancel(ctx context.Context, id uuid.UUID) error {
	t, err := store.New(s.Pool).GetOwnTransfer(ctx, store.GetOwnTransferParams{ID: id, InitiatedBy: s.Sessions.UserUUID(ctx)})
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	return s.cancel(ctx, t, "customer")
}

// Change is one step of a transfer's status history.
type Change struct {
	Status string
	At     time.Time
}

// Detail is GET /transfers/{id}.
type Detail struct {
	Summary
	History []Change
}

// Get returns the caller's transfer with its status history.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Detail, error) {
	q := store.New(s.Pool)
	t, err := q.GetOwnTransfer(ctx, store.GetOwnTransferParams{ID: id, InitiatedBy: s.Sessions.UserUUID(ctx)})
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, httpx.ErrNotFound
	}
	if err != nil {
		return Detail{}, err
	}
	sum, err := s.summary(ctx, q, t)
	if err != nil {
		return Detail{}, err
	}
	rows, err := q.TransferHistory(ctx, pgtype.Text{String: t.ID.String(), Valid: true})
	if err != nil {
		return Detail{}, err
	}
	d := Detail{Summary: sum}
	for _, r := range rows {
		d.History = append(d.History, Change{strings.TrimPrefix(r.Action, "transfer_"), r.CreatedAt.Time})
	}
	return d, nil
}
