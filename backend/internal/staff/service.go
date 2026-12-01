// Package staff is the staff console: the KYC review queue and decision,
// customer lookup, and maker-checker requests (support or a manager raises,
// a different manager approves with an authenticator code).
package staff

import (
	"context"
	"encoding/hex"
	"encoding/json"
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
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/money"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
	"securebank/internal/store"
)

const (
	MaxCashDeposit  money.Paise = 1_00_000_00 // ₹1,00,000 per request
	requestLifetime             = 24 * time.Hour
	maxReason                   = 500 // runes; also a CHECK on staff_requests.reason
)

// Request types (the whitelist; also a CHECK on staff_requests.type).
const (
	FreezeAccount      = "freeze_account"
	UnfreezeAccount    = "unfreeze_account"
	CashDeposit        = "cash_deposit"
	ResetAuthenticator = "reset_authenticator"
)

// StepUpChecker checks a fresh authenticator code from the signed-in user (auth.Service).
type StepUpChecker interface {
	StepUp(ctx context.Context, code string) error
}

// Deps are the service's collaborators.
type Deps struct {
	Pool     *pgxpool.Pool
	Sessions *session.Manager
	Accounts *accounts.Service
	StepUp   StepUpChecker
	Mailer   otp.Mailer
	AuditKey []byte
}

// Service runs the staff console.
type Service struct{ Deps }

// New returns the staff console service.
func New(d Deps) *Service { return &Service{d} }

var (
	errDecided     = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This has already been decided."}
	errExpired     = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This request expired. Raise a new one if it is still needed."}
	errOwnRequest  = &httpx.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "A request must be decided by a manager who didn't raise it."}
	errNoCustomer  = &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Message: "No customer has that Customer ID."}
	errWrongState  = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "The account is not in a state this request can change."}
	errNeedReason  = httpx.Validation(map[string]string{"reason": "Give a reason (up to 500 characters)."})
	errUserChanged = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "The customer is no longer waiting for a KYC decision."}
)

type actor struct {
	id   uuid.UUID
	role string
}

func (s *Service) me(ctx context.Context) actor {
	return actor{s.Sessions.UserUUID(ctx), s.Sessions.Role(ctx)}
}

func (s *Service) event(ctx context.Context, a actor, category, action, targetType, targetID string, details map[string]string) audit.Event {
	e := audit.New(ctx, a.id, a.role, category, action)
	e.TargetType, e.TargetID, e.Details = targetType, targetID, details
	return e
}

// send emails a customer after the change committed; a failure is logged, never undoes it.
func (s *Service) send(ctx context.Context, userID uuid.UUID, t mail.Template, to string, data map[string]string) {
	if err := s.Mailer.Send(ctx, uuid.NullUUID{UUID: userID, Valid: true}, t, to, data); err != nil {
		slog.ErrorContext(ctx, "send staff console email", "template", string(t), "error", err.Error())
	}
}

func reason(r string) (string, error) {
	r = strings.TrimSpace(r)
	if r == "" || len([]rune(r)) > maxReason {
		return "", errNeedReason
	}
	return r, nil
}

// page turns a cursor into the keyset start for an oldest-first queue.
func page(cursor string) (time.Time, uuid.UUID, error) {
	at, id, ok, err := pagination.Decode(cursor)
	if !ok {
		at, id = time.Unix(0, 0), uuid.Nil
	}
	return at, id, err
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

// ---- KYC ----

// KYCItem is a row of the review queue.
type KYCItem struct {
	ID         uuid.UUID
	CustomerID string
	FullName   string
	DocType    string
	UploadedAt time.Time
	Status     string
}

// Summary counts what waits for staff: pending KYC documents, live pending
// requests and held transfers.
type Summary struct{ PendingKYC, PendingRequests, HeldTransfers int64 }

func (s *Service) Summary(ctx context.Context) (Summary, error) {
	r, err := store.New(s.Pool).StaffSummary(ctx)
	return Summary{r.PendingKyc, r.PendingRequests, r.HeldTransfers}, err
}

// KYCQueue lists documents with the status, oldest first.
func (s *Service) KYCQueue(ctx context.Context, status, cursor string, limit int) ([]KYCItem, string, error) {
	at, id, err := page(cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := store.New(s.Pool).ListKYC(ctx, store.ListKYCParams{Status: status, AfterAt: ts(at), AfterID: id,
		MaxRows: int32(limit + 1)}) //nolint:gosec // limit is 1..50
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = pagination.Encode(rows[limit-1].CreatedAt.Time, rows[limit-1].ID)
	}
	out := make([]KYCItem, 0, len(rows))
	for _, r := range rows {
		out = append(out, KYCItem{r.ID, r.CustomerID, r.FullName, r.DocType, r.CreatedAt.Time, r.Status})
	}
	return out, next, nil
}

// Customer is what staff see of a customer: contact details masked.
type Customer struct {
	CustomerID   string
	FullName     string
	EmailMasked  string
	MobileMasked string
	JoinedAt     time.Time
}

func customer(customerID, fullName, email, mobile string, joined time.Time) Customer {
	return Customer{customerID, fullName, accounts.MaskEmail(email), accounts.MaskMobile(mobile), joined}
}

// KYCDetail is one document's metadata (the file itself is the audited download).
type KYCDetail struct {
	Customer     Customer
	DocType      string
	Mime         string
	SizeBytes    int32
	SHA256       string
	Status       string
	RejectReason string
	UploadedAt   time.Time
}

// KYCDocument returns a document's review details.
func (s *Service) KYCDocument(ctx context.Context, id uuid.UUID) (KYCDetail, error) {
	r, err := store.New(s.Pool).GetKYCReview(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return KYCDetail{}, httpx.ErrNotFound
	}
	if err != nil {
		return KYCDetail{}, err
	}
	return KYCDetail{customer(r.CustomerID, r.FullName, r.Email, r.Mobile, r.JoinedAt.Time), r.DocType, r.Mime, r.SizeBytes,
		hex.EncodeToString(r.Sha256), r.Status, r.RejectReason.String, r.CreatedAt.Time}, nil
}

// DecideKYC approves (account + welcome credit) or rejects (with a reason;
// the customer may upload again) a pending document, audited in the same
// transaction, then emails the customer.
func (s *Service) DecideKYC(ctx context.Context, id uuid.UUID, approve bool, rejectReason string) (accountMasked string, err error) {
	a := s.me(ctx)
	status, fromStatus, toStatus := "approved", "pending_kyc", "active"
	if !approve {
		if rejectReason, err = reason(rejectReason); err != nil {
			return "", err
		}
		status, toStatus = "rejected", "onboarding"
	}
	var u store.User
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		userID, err := q.DecideKYC(ctx, store.DecideKYCParams{Status: status, Reviewer: uuid.NullUUID{UUID: a.id, Valid: true},
			RejectReason: pgtype.Text{String: rejectReason, Valid: !approve}, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			if _, gerr := q.GetKYCDocument(ctx, id); errors.Is(gerr, pgx.ErrNoRows) {
				return httpx.ErrNotFound
			}
			return errDecided
		}
		if err != nil {
			return err
		}
		if n, err := q.SetUserStatusFrom(ctx, store.SetUserStatusFromParams{ToStatus: toStatus, ID: userID, FromStatus: fromStatus}); err != nil {
			return err
		} else if n == 0 {
			return errUserChanged
		}
		if u, err = q.GetUserByID(ctx, userID); err != nil {
			return err
		}
		details := map[string]string{"user_id": userID.String()}
		if approve {
			acct, err := s.Accounts.Open(ctx, q, accounts.Opening{UserID: userID, FullName: u.FullName, ApprovedBy: a.id, ApproverRole: a.role})
			if err != nil {
				return err
			}
			accountMasked = accounts.Mask(acct.AccountNumber)
			details["account_id"] = acct.ID.String()
		} else {
			details["reason"] = rejectReason
		}
		return audit.Append(ctx, q, s.AuditKey, s.event(ctx, a, audit.Staff, "kyc_"+status, "kyc_documents", id.String(), details))
	})
	if err != nil {
		return "", err
	}
	if approve {
		s.send(ctx, u.ID, mail.KYCApproved, u.Email, map[string]string{"Name": u.FullName, "Account": accountMasked})
	} else {
		s.send(ctx, u.ID, mail.KYCRejected, u.Email, map[string]string{"Name": u.FullName, "Reason": rejectReason})
	}
	return accountMasked, nil
}

// ---- Customer lookup ----

// Account is a customer's account as staff see it.
type Account struct {
	ID           uuid.UUID
	Type         string
	MaskedNumber string
	Handle       string
	Balance      money.Paise
	Status       string
}

// CustomerView is the lookup result.
type CustomerView struct {
	Customer  Customer
	Accounts  []Account
	Status    string
	KYCStatus string
}

// LookUpCustomer finds a customer by exact customer ID only (no search, so
// staff can't browse customers) and audits the view.
func (s *Service) LookUpCustomer(ctx context.Context, customerID string) (CustomerView, error) {
	var v CustomerView
	err := db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		u, err := q.GetCustomerByCustomerID(ctx, customerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoCustomer
		}
		if err != nil {
			return err
		}
		v = CustomerView{Customer: customer(u.CustomerID, u.FullName, u.Email, u.Mobile, u.CreatedAt.Time), Status: u.Status, KYCStatus: "none"}
		accts, err := q.ListUserAccounts(ctx, uuid.NullUUID{UUID: u.ID, Valid: true})
		if err != nil {
			return err
		}
		for _, a := range accts {
			v.Accounts = append(v.Accounts, Account{a.ID, a.Type, accounts.Mask(a.AccountNumber), a.Handle.String, money.Paise(a.BalancePaise), a.Status})
		}
		k, err := q.LatestKYC(ctx, u.ID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			v.KYCStatus = k.Status
		}
		return audit.Append(ctx, q, s.AuditKey, s.event(ctx, s.me(ctx), audit.Staff, "customer_viewed", "user", u.ID.String(), nil))
	})
	return v, err
}

// ---- Maker-checker requests ----

// NewRequest is POST /staff/requests.
type NewRequest struct {
	Type             string
	TargetCustomerID string
	AccountID        string // freeze, unfreeze, cash deposit
	Amount           string // cash deposit
	Reason           string
}

type payload struct {
	Amount string `json:"amount,omitempty"`
}

// Raise records a pending request (it expires after 24 h), audited.
func (s *Service) Raise(ctx context.Context, in NewRequest) (uuid.UUID, error) {
	why, err := reason(in.Reason)
	if err != nil {
		return uuid.Nil, err
	}
	needsAccount := in.Type != ResetAuthenticator
	fields := map[string]string{}
	switch {
	case needsAccount && in.AccountID == "":
		fields["account_id"] = "Choose the account."
	case !needsAccount && in.AccountID != "":
		fields["account_id"] = "This request type doesn't take an account."
	}
	var p payload
	switch {
	case in.Type == CashDeposit && in.Amount == "":
		fields["amount"] = "Enter the amount."
	case in.Type == CashDeposit:
		amt, err := money.Parse(in.Amount)
		if err != nil || amt <= 0 || amt > MaxCashDeposit {
			fields["amount"] = "Enter an amount from 0.01 to 100000.00."
		}
		p.Amount = amt.String()
	case in.Amount != "":
		fields["amount"] = "This request type doesn't take an amount."
	}
	if len(fields) > 0 {
		return uuid.Nil, httpx.Validation(fields)
	}

	a := s.me(ctx)
	var id uuid.UUID
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		u, err := q.GetCustomerByCustomerID(ctx, in.TargetCustomerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoCustomer
		}
		if err != nil {
			return err
		}
		account := uuid.NullUUID{}
		if needsAccount {
			acctID, perr := uuid.Parse(in.AccountID)
			if perr != nil {
				return httpx.ErrNotFound
			}
			acct, err := q.GetUserAccount(ctx, store.GetUserAccountParams{ID: acctID, UserID: uuid.NullUUID{UUID: u.ID, Valid: true}})
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.ErrNotFound // not this customer's account
			}
			if err != nil {
				return err
			}
			account = uuid.NullUUID{UUID: acct.ID, Valid: true}
		}
		raw, _ := json.Marshal(p)
		if id, err = q.InsertStaffRequest(ctx, store.InsertStaffRequestParams{Type: in.Type, TargetUserID: u.ID, TargetAccountID: account,
			Payload: raw, Reason: why, MakerID: a.id, ExpiresAt: ts(time.Now().Add(requestLifetime))}); err != nil {
			return err
		}
		return audit.Append(ctx, q, s.AuditKey, s.event(ctx, a, audit.Staff, "staff_request_raised", "staff_requests", id.String(),
			map[string]string{"type": in.Type, "user_id": u.ID.String()}))
	})
	return id, err
}

// RequestItem is a row of the requests queue.
type RequestItem struct {
	ID               uuid.UUID
	Type             string
	TargetCustomerID string
	AccountMasked    string
	Amount           string
	Reason           string
	Status           string
	MakerCustomerID  string
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

// Requests lists requests with the status, oldest first.
func (s *Service) Requests(ctx context.Context, status, cursor string, limit int) ([]RequestItem, string, error) {
	at, id, err := page(cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := store.New(s.Pool).ListStaffRequests(ctx, store.ListStaffRequestsParams{Status: status, AfterAt: ts(at), AfterID: id,
		MaxRows: int32(limit + 1)}) //nolint:gosec // limit is 1..50
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = pagination.Encode(rows[limit-1].CreatedAt.Time, rows[limit-1].ID)
	}
	out := make([]RequestItem, 0, len(rows))
	for _, r := range rows {
		var p payload
		_ = json.Unmarshal(r.Payload, &p)
		item := RequestItem{ID: r.ID, Type: r.Type, TargetCustomerID: r.TargetCustomerID, Amount: p.Amount, Reason: r.Reason,
			Status: r.Status, MakerCustomerID: r.MakerCustomerID, CreatedAt: r.CreatedAt.Time, ExpiresAt: r.ExpiresAt.Time}
		if r.AccountNumber.Valid {
			item.AccountMasked = accounts.Mask(r.AccountNumber.String)
		}
		if item.Status == "pending" && !item.ExpiresAt.After(time.Now()) {
			item.Status = "expired"
		}
		out = append(out, item)
	}
	return out, next, nil
}

// pending loads a request for a decision and refuses its maker. The CHECK on
// staff_requests refuses checker = maker as well.
func (s *Service) pending(ctx context.Context, id uuid.UUID, a actor) (store.StaffRequest, error) {
	r, err := store.New(s.Pool).GetStaffRequest(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, httpx.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if r.MakerID == a.id {
		return r, errOwnRequest
	}
	return r, nil
}

// decide marks the request decided (only if still pending and unexpired),
// runs effect and the audit entry, all in one transaction.
func (s *Service) decide(ctx context.Context, id uuid.UUID, a actor, status string, details map[string]string,
	effect func(q *store.Queries, r store.StaffRequest) error) error {
	err := db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		r, err := q.DecideStaffRequest(ctx, store.DecideStaffRequestParams{Status: status, CheckerID: uuid.NullUUID{UUID: a.id, Valid: true}, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return errDecided // or expired: sorted out below, outside this transaction
		}
		if err != nil {
			return err
		}
		if err := effect(q, r); err != nil {
			return err
		}
		details["type"], details["user_id"] = r.Type, r.TargetUserID.String()
		return audit.Append(ctx, q, s.AuditKey, s.event(ctx, a, audit.Staff, "staff_request_"+status, "staff_requests", id.String(), details))
	})
	if errors.Is(err, errDecided) {
		q := store.New(s.Pool)
		if r, gerr := q.GetStaffRequest(ctx, id); gerr == nil && r.Status == "pending" {
			_ = q.ExpireStaffRequest(ctx, id)
			return errExpired
		}
	}
	return err
}

// Approve runs a request's effect. Managers only (route), never the maker,
// and only with a fresh authenticator code.
func (s *Service) Approve(ctx context.Context, id uuid.UUID, totpCode string) error {
	a := s.me(ctx)
	if _, err := s.pending(ctx, id, a); err != nil {
		return err
	}
	if err := s.StepUp.StepUp(ctx, totpCode); err != nil {
		return err
	}
	var alert func()
	details := map[string]string{}
	err := s.decide(ctx, id, a, "approved", details, func(q *store.Queries, r store.StaffRequest) error {
		var err error
		alert, err = s.apply(ctx, q, r, details)
		return err
	})
	if err == nil && alert != nil {
		alert()
	}
	return err
}

// Reject closes a request without effect; the reason goes into the audit log.
func (s *Service) Reject(ctx context.Context, id uuid.UUID, rejectReason string) error {
	why, err := reason(rejectReason)
	if err != nil {
		return err
	}
	a := s.me(ctx)
	if _, err := s.pending(ctx, id, a); err != nil {
		return err
	}
	return s.decide(ctx, id, a, "rejected", map[string]string{"reason": why}, func(*store.Queries, store.StaffRequest) error { return nil })
}

var ist = time.FixedZone("IST", 5*3600+1800)

func istNow() string { return time.Now().In(ist).Format("2 Jan 2006, 3:04 PM") + " IST" }

// apply runs an approved request's effect in the decision's transaction and
// returns what to send once it has committed. The account's state is
// re-checked here, at approval, not when the request was raised.
func (s *Service) apply(ctx context.Context, q *store.Queries, r store.StaffRequest, details map[string]string) (func(), error) {
	user := uuid.NullUUID{UUID: r.TargetUserID, Valid: true}
	switch r.Type {
	case FreezeAccount, UnfreezeAccount:
		from, to := "active", "frozen"
		if r.Type == UnfreezeAccount {
			from, to = "frozen", "active"
		}
		n, err := q.SetAccountStatusFrom(ctx, store.SetAccountStatusFromParams{ToStatus: to, ID: r.TargetAccountID.UUID, UserID: user, FromStatus: from})
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, errWrongState
		}
		if r.Type == UnfreezeAccount { // a self-freeze also froze the user; only staff lift it
			if _, err := q.SetUserStatusFrom(ctx, store.SetUserStatusFromParams{ToStatus: "active", ID: r.TargetUserID, FromStatus: "frozen"}); err != nil {
				return nil, err
			}
		}
		details["account_id"] = r.TargetAccountID.UUID.String()
		u, err := q.GetUserByID(ctx, r.TargetUserID)
		if err != nil {
			return nil, err
		}
		acct, err := q.GetAccount(ctx, r.TargetAccountID.UUID)
		if err != nil {
			return nil, err
		}
		change := "Your account " + accounts.Mask(acct.AccountNumber) + " was frozen by the bank"
		if r.Type == UnfreezeAccount {
			change = "Your account " + accounts.Mask(acct.AccountNumber) + " was unfrozen by the bank"
		}
		return func() {
			s.send(ctx, u.ID, mail.SecurityAlert, u.Email, map[string]string{"Name": u.FullName, "Change": change, "Time": istNow()})
		}, nil

	case CashDeposit:
		var p payload
		if err := json.Unmarshal(r.Payload, &p); err != nil {
			return nil, err
		}
		amt, err := money.Parse(p.Amount)
		if err != nil || amt <= 0 || amt > MaxCashDeposit {
			return nil, errors.New("staff: stored cash deposit amount out of range")
		}
		t, err := accounts.Deposit(ctx, q, r.TargetAccountID.UUID, amt, r.MakerID)
		if errors.Is(err, accounts.ErrAccountInactive) {
			return nil, errWrongState
		}
		if err != nil {
			return nil, err
		}
		details["account_id"], details["amount"], details["reference"] = r.TargetAccountID.UUID.String(), amt.String(), t.Reference
		u, err := q.GetUserByID(ctx, r.TargetUserID)
		if err != nil {
			return nil, err
		}
		acct, err := q.GetAccount(ctx, r.TargetAccountID.UUID) // the balance after the deposit
		if err != nil {
			return nil, err
		}
		return func() {
			s.send(ctx, u.ID, mail.CreditAlert, u.Email, map[string]string{"Name": u.FullName, "Amount": amt.String(),
				"Account": accounts.Mask(acct.AccountNumber), "Reference": t.Reference, "Balance": money.Paise(acct.BalancePaise).String()})
		}, nil

	case ResetAuthenticator:
		u, err := q.GetUserByID(ctx, r.TargetUserID)
		if err != nil {
			return nil, err
		}
		for _, f := range []func(context.Context, uuid.UUID) error{q.DeleteTOTP, q.DeleteRecoveryCodes, q.RevokeAllSessions} {
			if err := f(ctx, r.TargetUserID); err != nil {
				return nil, err
			}
		}
		// At the next sign-in the customer confirms an email code and enrols again.
		return func() {
			s.send(ctx, u.ID, mail.SecurityAlert, u.Email, map[string]string{"Name": u.FullName,
				"Change": "Your authenticator app was reset by the bank", "Time": istNow()})
		}, nil
	}
	return nil, errors.New("staff: unknown request type " + r.Type)
}
