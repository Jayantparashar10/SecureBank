package accounts

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/money"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
	"securebank/internal/store"
)

// Viewer shows a customer their own accounts and statements.
type Viewer struct {
	pool     *pgxpool.Pool
	sessions *session.Manager
}

// NewViewer returns the read side of accounts.
func NewViewer(pool *pgxpool.Pool, sessions *session.Manager) *Viewer {
	return &Viewer{pool: pool, sessions: sessions}
}

func (v *Viewer) owner(ctx context.Context) uuid.NullUUID {
	return uuid.NullUUID{UUID: v.sessions.UserUUID(ctx), Valid: true}
}

// List returns the caller's accounts.
func (v *Viewer) List(ctx context.Context) ([]store.Account, error) {
	return store.New(v.pool).ListUserAccounts(ctx, v.owner(ctx))
}

// Get returns one of the caller's accounts; another customer's is "not found".
func (v *Viewer) Get(ctx context.Context, id uuid.UUID) (store.Account, error) {
	a, err := store.New(v.pool).GetUserAccount(ctx, store.GetUserAccountParams{ID: id, UserID: v.owner(ctx)})
	if errors.Is(err, pgx.ErrNoRows) {
		return a, httpx.ErrNotFound
	}
	return a, err
}

// Range is [From, To): whole India days, at most one year.
type Range struct{ From, To time.Time }

// Transaction is one line of a statement.
type Transaction struct {
	ID           uuid.UUID
	Reference    string
	Debit        bool
	Amount       money.Paise
	Counterparty string // masked name, or "SecureBank" for the treasury
	Remark       string
	Status       string
	CreatedAt    time.Time
	BalanceAfter *money.Paise // completed transactions only
}

var newest = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// Transactions returns a page of the account's transactions in the range,
// newest first. The account must be the caller's (404 otherwise).
func (v *Viewer) Transactions(ctx context.Context, accountID uuid.UUID, rng Range, cursor string, limit int) ([]Transaction, string, error) {
	if _, err := v.Get(ctx, accountID); err != nil {
		return nil, "", err
	}
	at, id, ok, err := pagination.Decode(cursor)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		at, id = newest, uuid.Max
	}
	items, err := v.page(ctx, accountID, rng, at, id, limit+1)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = pagination.Encode(items[limit-1].CreatedAt, items[limit-1].ID)
	}
	return items, next, nil
}

func (v *Viewer) page(ctx context.Context, accountID uuid.UUID, rng Range, beforeAt time.Time, beforeID uuid.UUID, n int) ([]Transaction, error) {
	ts := func(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
	rows, err := store.New(v.pool).ListAccountTransactions(ctx, store.ListAccountTransactionsParams{AccountID: accountID,
		FromAt: ts(rng.From), ToAt: ts(rng.To), BeforeAt: ts(beforeAt), BeforeID: beforeID, MaxRows: int32(n)}) //nolint:gosec // n ≤ 501
	if err != nil {
		return nil, err
	}
	out := make([]Transaction, 0, len(rows))
	for _, r := range rows {
		t := Transaction{ID: r.ID, Reference: r.Reference, Debit: r.Outgoing, Amount: money.Paise(r.AmountPaise), Counterparty: "SecureBank",
			Remark: r.Remark, Status: r.Status, CreatedAt: r.CreatedAt.Time}
		if r.CounterpartyName.Valid {
			t.Counterparty = MaskName(r.CounterpartyName.String)
		}
		if r.BalanceAfter.Valid {
			b := money.Paise(r.BalanceAfter.Int64)
			t.BalanceAfter = &b
		}
		out = append(out, t)
	}
	return out, nil
}

var ist = time.FixedZone("IST", 5*3600+1800)

// csvCell stops a spreadsheet from running a cell as a formula: a cell that
// starts with =, +, -, @, tab or carriage return gets a leading '.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// WriteCSV writes the account's statement for the range, newest first. The
// caller has already checked the account is theirs (Get).
func (v *Viewer) WriteCSV(ctx context.Context, w io.Writer, accountID uuid.UUID, rng Range) error {
	cw := csv.NewWriter(w)
	write := func(cells ...string) error {
		for i, c := range cells {
			cells[i] = csvCell(c)
		}
		return cw.Write(cells)
	}
	if err := write("Date (IST)", "Reference", "Type", "Amount (INR)", "Counterparty", "Remark", "Status", "Balance after (INR)"); err != nil {
		return err
	}
	at, id := newest, uuid.Max
	for {
		items, err := v.page(ctx, accountID, rng, at, id, 500)
		if err != nil {
			return err
		}
		for _, t := range items {
			kind, balance := "Credit", ""
			if t.Debit {
				kind = "Debit"
			}
			if t.BalanceAfter != nil {
				balance = t.BalanceAfter.String()
			}
			if err := write(t.CreatedAt.In(ist).Format("2006-01-02 15:04"), t.Reference, kind, t.Amount.String(), t.Counterparty,
				t.Remark, t.Status, balance); err != nil {
				return err
			}
		}
		if len(items) < 500 {
			break
		}
		at, id = items[len(items)-1].CreatedAt, items[len(items)-1].ID
	}
	cw.Flush()
	return cw.Error()
}
