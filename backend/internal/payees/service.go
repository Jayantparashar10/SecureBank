// Package payees lets a customer save recipients: a rate-limited lookup
// that reveals only a masked name, an email code bound to the new payee, and
// a 10-minute cooling period before the first transfer.
package payees

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/otp"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/store"
)

const (
	LookupLifetime = 10 * time.Minute
	CoolingPeriod  = 10 * time.Minute
)

var (
	errNotFound = &httpx.Error{Status: http.StatusNotFound, Code: "not_found",
		Message: "No account matches. Check the handle or account number."} // the same for every reason
	errBadQuery = httpx.Validation(map[string]string{"handle_or_account": "Enter a handle like asha0427@securebank or a 12-digit account number."})
	errTypo     = httpx.Validation(map[string]string{"handle_or_account": "That account number isn't valid. Check for a mistyped digit."})
	errToken    = &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Message: "That lookup has expired. Look the payee up again."}
	errExists   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This account is already one of your payees."}
	errVerified = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "This payee is already confirmed."}
	errBadCode  = httpx.Validation(map[string]string{"otp": "That code is incorrect or has expired."})
	errLocked   = &httpx.Error{Status: http.StatusLocked, Code: "locked", Message: "Too many wrong codes. Ask for a new code."}

	// ErrNotConfirmed refuses a transfer to an unconfirmed payee; ForTransfer also refuses a cooling one.
	ErrNotConfirmed = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Confirm this payee with the emailed code first."}
)

var handlePattern = regexp.MustCompile(`^[a-z]+[0-9]{4}@securebank$`)
var numberPattern = regexp.MustCompile(`^[0-9]{12}$`)

// Deps are the service's collaborators.
type Deps struct {
	Pool     *pgxpool.Pool
	Sessions *session.Manager
	OTP      *otp.Service
	Limiter  *ratelimit.Limiter
	TokenKey []byte // TOKEN_HMAC_KEY
	AuditKey []byte
	Now      func() time.Time // nil: time.Now
}

// Service manages payees.
type Service struct{ Deps }

// New returns the payee service.
func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Service{d}
}

// target is an account that can become a payee.
type target struct {
	id     uuid.UUID
	owner  uuid.NullUUID
	number string
	name   string
}

func (s *Service) tokenHash(token string) []byte {
	return crypto.MAC(s.TokenKey, []byte("payee_lookup:"+token))
}

// Lookup finds another customer's active account by handle or account
// number. Everything that can't be a payee (unknown, the caller's own, the
// treasury, frozen or closed) gives the same 404. Each lookup with a well-formed
// query counts towards 10 per hour per user, found or not.
func (s *Service) Lookup(ctx context.Context, query string) (masked, token string, err error) {
	query = strings.ToLower(strings.TrimSpace(query))
	isNumber := numberPattern.MatchString(query)
	switch {
	case isNumber && !accounts.ValidNumber(query):
		return "", "", errTypo
	case !isNumber && !handlePattern.MatchString(query):
		return "", "", errBadQuery
	}
	userID := s.Sessions.UserUUID(ctx)
	if err := s.Limiter.Allow(ctx, ratelimit.PayeeLookup, userID.String()); err != nil {
		return "", "", err
	}

	q := store.New(s.Pool)
	var t target
	if isNumber {
		r, ferr := q.FindPayeeAccountByNumber(ctx, query)
		t, err = target{r.ID, r.UserID, r.AccountNumber, r.FullName}, ferr
	} else {
		r, ferr := q.FindPayeeAccountByHandle(ctx, pgtype.Text{String: query, Valid: true})
		t, err = target{r.ID, r.UserID, r.AccountNumber, r.FullName}, ferr
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && t.owner.UUID == userID {
		return "", "", errNotFound
	}
	if err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(crypto.RandomBytes(32))
	if err := q.InsertPayeeLookup(ctx, store.InsertPayeeLookupParams{UserID: userID, AccountID: t.id, TokenHash: s.tokenHash(token),
		ExpiresAt: pgtype.Timestamptz{Time: s.Now().Add(LookupLifetime), Valid: true}}); err != nil {
		return "", "", err
	}
	return accounts.MaskName(t.name), token, nil
}

// binding ties the add_payee code to this payee and its account, so one
// payee's code can't confirm another.
func binding(payeeID, accountID uuid.UUID) string {
	return "add_payee:" + payeeID.String() + ":" + accountID.String()
}

// Add redeems a lookup token and emails a confirmation code. Adding the same
// account again while it is still unconfirmed renames it and sends a new code.
func (s *Service) Add(ctx context.Context, token, nickname string) (payeeID uuid.UUID, challenge otp.Challenge, err error) {
	userID := s.Sessions.UserUUID(ctx)
	var t store.GetPayeeAccountRow
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		accountID, err := q.TakePayeeLookup(ctx, store.TakePayeeLookupParams{TokenHash: s.tokenHash(token), UserID: userID,
			Now: pgtype.Timestamptz{Time: s.Now(), Valid: true}})
		if errors.Is(err, pgx.ErrNoRows) {
			return errToken
		}
		if err != nil {
			return err
		}
		if t, err = q.GetPayeeAccount(ctx, accountID); errors.Is(err, pgx.ErrNoRows) {
			return errNotFound // frozen or closed since the lookup
		} else if err != nil {
			return err
		}
		existing, err := q.CurrentPayeeFor(ctx, store.CurrentPayeeForParams{OwnerUserID: userID, PayeeAccountID: accountID})
		switch {
		case err == nil && existing.Status != "pending_otp":
			return errExists
		case err == nil:
			payeeID = existing.ID
			return q.RenamePendingPayee(ctx, store.RenamePendingPayeeParams{ID: existing.ID, OwnerUserID: userID, Nickname: nickname})
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		payeeID, err = q.InsertPayee(ctx, store.InsertPayeeParams{OwnerUserID: userID, PayeeAccountID: accountID, Nickname: nickname})
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" { // a simultaneous add of the same account
			return errExists
		}
		return err
	})
	if err != nil {
		return uuid.Nil, otp.Challenge{}, err
	}
	u, err := store.New(s.Pool).GetUserByID(ctx, userID)
	if err != nil {
		return uuid.Nil, otp.Challenge{}, err
	}
	// Outside the transaction: otp takes its own connections, and holding a
	// transaction while waiting for a second one can deadlock the pool.
	challenge, err = s.OTP.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName}, otp.AddPayee,
		binding(payeeID, t.ID), map[string]string{"Payee": accounts.MaskName(t.FullName)})
	return payeeID, challenge, err
}

// Resend emails a new code for a payee still waiting for one (the first code
// expired, was locked, or was refused by the OTP's 60 s spacing), without a
// new lookup. Same binding as Add's code; the OTP's spacing and hourly limits
// apply.
func (s *Service) Resend(ctx context.Context, payeeID uuid.UUID) (otp.Challenge, error) {
	userID := s.Sessions.UserUUID(ctx)
	q := store.New(s.Pool)
	p, err := q.GetPayee(ctx, store.GetPayeeParams{ID: payeeID, OwnerUserID: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return otp.Challenge{}, httpx.ErrNotFound
	}
	if err != nil {
		return otp.Challenge{}, err
	}
	if p.Status != "pending_otp" {
		return otp.Challenge{}, errVerified
	}
	t, err := q.GetPayeeAccount(ctx, p.PayeeAccountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return otp.Challenge{}, errNotFound // frozen or closed since it was added
	}
	if err != nil {
		return otp.Challenge{}, err
	}
	u, err := q.GetUserByID(ctx, userID)
	if err != nil {
		return otp.Challenge{}, err
	}
	return s.OTP.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName}, otp.AddPayee,
		binding(p.ID, t.ID), map[string]string{"Payee": accounts.MaskName(t.FullName)})
}

// Verify checks the code and starts the cooling period.
func (s *Service) Verify(ctx context.Context, payeeID, challengeID uuid.UUID, code string) (time.Time, error) {
	userID := s.Sessions.UserUUID(ctx)
	p, err := store.New(s.Pool).GetPayee(ctx, store.GetPayeeParams{ID: payeeID, OwnerUserID: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, httpx.ErrNotFound
	}
	if err != nil {
		return time.Time{}, err
	}
	if p.Status != "pending_otp" {
		return time.Time{}, errVerified
	}
	switch err := s.OTP.Verify(ctx, challengeID, userID, otp.AddPayee, binding(p.ID, p.PayeeAccountID), code); {
	case errors.Is(err, otp.ErrLocked):
		return time.Time{}, errLocked
	case errors.Is(err, otp.ErrInvalid):
		return time.Time{}, errBadCode
	case err != nil:
		return time.Time{}, err
	}
	activeAt := s.Now().Add(CoolingPeriod)
	e := audit.New(ctx, userID, "customer", audit.Account, "payee_added")
	e.TargetType, e.TargetID = "payees", p.ID.String()
	e.Details = map[string]string{"account_id": p.PayeeAccountID.String()}
	err = db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		n, err := q.StartPayeeCooling(ctx, store.StartPayeeCoolingParams{ID: p.ID, OwnerUserID: userID,
			ActiveAt: pgtype.Timestamptz{Time: activeAt, Valid: true}})
		if err != nil {
			return err
		}
		if n == 0 {
			return errVerified
		}
		return audit.Append(ctx, q, s.AuditKey, e)
	})
	return activeAt, err
}

// Payee is a row of the customer's payee list.
type Payee struct {
	ID           uuid.UUID
	Nickname     string
	NameMasked   string
	NumberMasked string
	Status       string // pending_otp, cooling, or active once the cooling period is over
	ActiveAt     *time.Time
}

// List returns the customer's payees (removed ones left out).
func (s *Service) List(ctx context.Context) ([]Payee, error) {
	rows, err := store.New(s.Pool).ListPayees(ctx, s.Sessions.UserUUID(ctx))
	if err != nil {
		return nil, err
	}
	out := make([]Payee, 0, len(rows))
	for _, r := range rows {
		p := Payee{ID: r.ID, Nickname: r.Nickname, NameMasked: accounts.MaskName(r.FullName), NumberMasked: accounts.Mask(r.AccountNumber), Status: r.Status}
		if r.ActiveAt.Valid {
			at := r.ActiveAt.Time
			p.ActiveAt = &at
			if p.Status == "cooling" && !s.Now().Before(at) {
				p.Status = "active"
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// Remove soft-deletes a payee (the row stays for past transfers).
func (s *Service) Remove(ctx context.Context, payeeID uuid.UUID) error {
	userID := s.Sessions.UserUUID(ctx)
	e := audit.New(ctx, userID, "customer", audit.Account, "payee_removed")
	e.TargetType, e.TargetID = "payees", payeeID.String()
	return db.WithTx(ctx, s.Pool, func(q *store.Queries) error {
		n, err := q.RemovePayee(ctx, store.RemovePayeeParams{ID: payeeID, OwnerUserID: userID})
		if err != nil {
			return err
		}
		if n == 0 {
			return httpx.ErrNotFound
		}
		return audit.Append(ctx, q, s.AuditKey, e)
	})
}

// ForTransfer returns the payee's account if the customer may pay it now:
// their own, confirmed, and past the cooling period. Transfers call it at
// creation and again at confirmation.
func (s *Service) ForTransfer(ctx context.Context, q *store.Queries, ownerID, payeeID uuid.UUID) (uuid.UUID, error) {
	p, err := q.GetPayee(ctx, store.GetPayeeParams{ID: payeeID, OwnerUserID: ownerID})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, httpx.ErrNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}
	switch {
	case p.Status == "pending_otp":
		return uuid.Nil, ErrNotConfirmed
	case s.Now().Before(p.ActiveAt.Time):
		return uuid.Nil, &httpx.Error{Status: http.StatusConflict, Code: "conflict",
			Message: "New payees can be paid 10 minutes after they are added. Try again after " + istTime(p.ActiveAt.Time) + "."}
	}
	return p.PayeeAccountID, nil
}

var ist = time.FixedZone("IST", 5*3600+1800)

func istTime(t time.Time) string { return t.In(ist).Format("2 Jan 2006, 3:04 PM") + " IST" }
