// Package accounts opens savings accounts and owns the double-entry ledger.
// Every balance change is a completed transfer with one debit row and
// one credit row; the cached balance on accounts must always equal the sum of
// the account's ledger rows (Reconcile).
package accounts

import (
	"context"
	"encoding/base32"
	"errors"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"securebank/internal/audit"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/money"
	"securebank/internal/store"
)

// WelcomeCredit is paid from the treasury when KYC is approved.
const WelcomeCredit money.Paise = 10_000_00

// ErrAlreadyOpen means the customer already has their savings account.
var ErrAlreadyOpen = errors.New("accounts: customer already has a savings account")

const draws = 5 // attempts at a free account number, handle or reference

// Service opens accounts. Its methods run inside the caller's transaction.
type Service struct{ auditKey []byte }

// New takes AUDIT_HMAC_KEY.
func New(auditKey []byte) *Service { return &Service{auditKey: auditKey} }

// Opening describes a KYC approval.
type Opening struct {
	UserID       uuid.UUID
	FullName     string
	ApprovedBy   uuid.UUID // the staff member: the welcome credit's initiator
	ApproverRole string
}

// Open creates the customer's savings account and pays the welcome credit as
// a normal welcome_credit transfer from the treasury, in the caller's
// transaction (a staff KYC approval), with both audit entries.
func (s *Service) Open(ctx context.Context, q *store.Queries, o Opening) (store.Account, error) {
	acct, err := openAccount(ctx, q, o)
	if err != nil {
		return store.Account{}, err
	}
	treasury, err := q.TreasuryAccount(ctx)
	if err != nil {
		return store.Account{}, err
	}
	t, err := insertCompleted(ctx, q, store.InsertCompletedTransferParams{
		Kind: "welcome_credit", FromAccountID: treasury.ID, ToAccountID: acct.ID,
		InitiatedBy: o.ApprovedBy, AmountPaise: int64(WelcomeCredit), Remark: "Welcome to SecureBank",
	})
	if err != nil {
		return store.Account{}, err
	}
	if err := Post(ctx, q, t); err != nil {
		return store.Account{}, err
	}

	opened := audit.New(ctx, o.ApprovedBy, o.ApproverRole, audit.Account, "account_opened")
	opened.TargetType, opened.TargetID = "accounts", acct.ID.String()
	opened.Details = map[string]string{"user_id": o.UserID.String()}
	credit := audit.New(ctx, o.ApprovedBy, o.ApproverRole, audit.Money, "welcome_credit")
	credit.TargetType, credit.TargetID = "transfers", t.ID.String()
	credit.Details = map[string]string{"reference": t.Reference, "amount": WelcomeCredit.String()}
	for _, e := range []audit.Event{opened, credit} {
		if err := audit.Append(ctx, q, s.auditKey, e); err != nil {
			return store.Account{}, err
		}
	}
	return q.LockAccount(ctx, acct.ID) // with the credited balance
}

// openAccount draws a number and handle until both are free. The insert skips
// conflicts instead of failing (which would abort the caller's transaction).
func openAccount(ctx context.Context, q *store.Queries, o Opening) (store.Account, error) {
	for range draws {
		acct, err := q.OpenAccount(ctx, store.OpenAccountParams{
			UserID:        uuid.NullUUID{UUID: o.UserID, Valid: true},
			AccountNumber: NewNumber(),
			Handle:        pgtype.Text{String: NewHandle(o.FullName), Valid: true},
		})
		if !errors.Is(err, pgx.ErrNoRows) {
			return acct, err
		}
		// A clash: the number, the handle, or this customer's existing account.
		has, err := q.HasSavingsAccount(ctx, uuid.NullUUID{UUID: o.UserID, Valid: true})
		if err != nil {
			return store.Account{}, err
		}
		if has {
			return store.Account{}, ErrAlreadyOpen
		}
	}
	return store.Account{}, errors.New("accounts: no free account number or handle")
}

// insertCompleted creates an internal credit with a fresh reference.
func insertCompleted(ctx context.Context, q *store.Queries, p store.InsertCompletedTransferParams) (store.Transfer, error) {
	for range draws {
		p.Reference = NewReference()
		t, err := q.InsertCompletedTransfer(ctx, p)
		if !errors.Is(err, pgx.ErrNoRows) {
			return t, err
		}
	}
	return store.Transfer{}, errors.New("accounts: no free transfer reference")
}

// NewNumber is 11 random digits and a Luhn check digit, so a mistyped digit
// or most swapped neighbours are caught before any lookup.
func NewNumber() string {
	payload := crypto.RandomDigits(11)
	return payload + strconv.Itoa(luhnCheckDigit(payload))
}

// ValidNumber reports whether s is 12 digits with a correct check digit.
func ValidNumber(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return luhnCheckDigit(s[:11]) == int(s[11]-'0')
}

// luhnCheckDigit returns the digit that makes payload+digit pass Luhn.
func luhnCheckDigit(payload string) int {
	sum := 0
	for i := range len(payload) {
		d := int(payload[len(payload)-1-i] - '0')
		if i%2 == 0 { // doubled: the rightmost payload digit sits next to the check digit
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return (10 - sum%10) % 10
}

// NewHandle is the first name's letters, lowercased, then 4 random digits:
// "Mary-Jane D'Souza" → "maryjane0427@securebank".
func NewHandle(fullName string) string {
	first, _, _ := strings.Cut(strings.TrimSpace(fullName), " ")
	var b strings.Builder
	for _, c := range strings.ToLower(first) {
		if c >= 'a' && c <= 'z' {
			b.WriteRune(c)
		}
	}
	return b.String() + crypto.RandomDigits(4) + "@securebank"
}

// NewReference is "TXN" and 10 base32 characters (50 random bits).
func NewReference() string {
	return "TXN" + base32.StdEncoding.EncodeToString(crypto.RandomBytes(7))[:10]
}

// Deposit pays a cash deposit from the treasury into the account, in the
// caller's transaction (an approved staff request).
func Deposit(ctx context.Context, q *store.Queries, accountID uuid.UUID, amount money.Paise, initiatedBy uuid.UUID) (store.Transfer, error) {
	treasury, err := q.TreasuryAccount(ctx)
	if err != nil {
		return store.Transfer{}, err
	}
	t, err := insertCompleted(ctx, q, store.InsertCompletedTransferParams{
		Kind: "cash_deposit", FromAccountID: treasury.ID, ToAccountID: accountID,
		InitiatedBy: initiatedBy, AmountPaise: int64(amount), Remark: "Cash deposit",
	})
	if err != nil {
		return store.Transfer{}, err
	}
	return t, Post(ctx, q, t)
}

// Mask hides all but the last 4 digits ("XXXXXXXX1234"). The full number is
// shown only on the customer's own account page.
func Mask(number string) string {
	if len(number) <= 4 {
		return number
	}
	return strings.Repeat("X", len(number)-4) + number[len(number)-4:]
}

// MaskName shows only the first letter of every name but the last: "R**** Sharma".
func MaskName(full string) string {
	words := strings.Fields(full)
	for i, w := range words {
		if i > 0 && i == len(words)-1 {
			break // the surname stays; a single name is masked too
		}
		r := []rune(w)
		words[i] = string(r[0]) + strings.Repeat("*", len(r)-1)
	}
	return strings.Join(words, " ")
}

// MaskEmail shows the first letter and the domain: a***@example.com.
func MaskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" {
		return "***"
	}
	return local[:1] + "***@" + domain
}

// MaskMobile keeps the last 4 digits: XXXXXX3210.
func MaskMobile(mobile string) string {
	if len(mobile) <= 4 {
		return mobile
	}
	return strings.Repeat("X", len(mobile)-4) + mobile[len(mobile)-4:]
}
