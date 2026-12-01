package accounts

import (
	"context"
	"errors"
	"math"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/money"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

func TestNumbersCarryALuhnCheckDigit(t *testing.T) {
	if luhnCheckDigit("7992739871") != 3 { // the textbook example, 79927398713
		t.Fatal("Luhn check digit of 7992739871 is not 3")
	}
	if !ValidNumber("100000000008") {
		t.Fatal("the treasury number is not valid")
	}
	for range 200 {
		n := NewNumber()
		if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(n) || !ValidNumber(n) {
			t.Fatalf("%s: not a valid 12-digit number", n)
		}
		// Luhn catches every single mistyped digit.
		for i := range 12 {
			for d := byte('0'); d <= '9'; d++ {
				if d == n[i] {
					continue
				}
				typo := n[:i] + string(d) + n[i+1:]
				if ValidNumber(typo) {
					t.Fatalf("%s accepted as a typo of %s", typo, n)
				}
			}
		}
	}
	for _, bad := range []string{"", "10000000000", "1000000000088", "10000000000a", "100000000007"} {
		if ValidNumber(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHandlesAndReferences(t *testing.T) {
	for name, prefix := range map[string]string{"Asha Verma": "asha", "Mary-Jane D'Souza": "maryjane", "  K. Rao": "k", "O'Neil": "oneil"} {
		if h := NewHandle(name); !regexp.MustCompile(`^` + prefix + `[0-9]{4}@securebank$`).MatchString(h) {
			t.Errorf("%q → %q", name, h)
		}
	}
	seen := map[string]bool{}
	for range 1000 {
		r := NewReference()
		if !regexp.MustCompile(`^TXN[A-Z2-7]{10}$`).MatchString(r) || seen[r] {
			t.Fatalf("reference %q malformed or repeated", r)
		}
		seen[r] = true
	}
}

// ---- against Postgres ----

func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func newUser(t *testing.T, pool *pgxpool.Pool, role string) store.User {
	t.Helper()
	u, err := store.New(pool).CreateUser(context.Background(), store.CreateUserParams{CustomerID: testdb.CustomerID(t, pool), Role: role,
		FullName: "Asha Verma", Email: "ledger." + crypto.RandomDigits(10) + "@example.test", Mobile: "9876543210", PasswordHash: "not-a-real-hash"})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

var testKey = testdb.AuditKey

// opened is a customer whose KYC a manager approved.
func opened(t *testing.T, pool *pgxpool.Pool, manager store.User) store.Account {
	t.Helper()
	c := newUser(t, pool, "customer")
	var acct store.Account
	err := db.WithTx(context.Background(), pool, func(q *store.Queries) (err error) {
		acct, err = New(testKey).Open(context.Background(), q, Opening{UserID: c.ID, FullName: c.FullName, ApprovedBy: manager.ID, ApproverRole: "manager"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return acct
}

func TestOpenPaysTheWelcomeCreditOnce(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	manager := newUser(t, pool, "manager")
	acct := opened(t, pool, manager)
	if acct.Type != "savings" || acct.Status != "active" || acct.BalancePaise != int64(WelcomeCredit) || !ValidNumber(acct.AccountNumber) ||
		!strings.HasPrefix(acct.Handle.String, "asha") {
		t.Fatalf("opened %+v", acct)
	}

	// One welcome_credit transfer from the treasury, posted as a debit and a credit.
	var kind, status, ref string
	var initiator uuid.UUID
	var debit, credit, after int64
	var treasury string
	err := pool.QueryRow(ctx, `SELECT t.kind, t.status, t.reference, t.initiated_by,
	        (SELECT amount_paise FROM ledger_entries WHERE transfer_id = t.id AND account_id = t.from_account_id),
	        (SELECT amount_paise FROM ledger_entries WHERE transfer_id = t.id AND account_id = t.to_account_id),
	        (SELECT balance_after_paise FROM ledger_entries WHERE transfer_id = t.id AND account_id = t.to_account_id),
	        (SELECT type FROM accounts WHERE id = t.from_account_id)
	    FROM transfers t WHERE t.to_account_id = $1`, acct.ID).Scan(&kind, &status, &ref, &initiator, &debit, &credit, &after, &treasury)
	if err != nil {
		t.Fatal(err)
	}
	if kind != "welcome_credit" || status != "completed" || initiator != manager.ID || treasury != "treasury" ||
		debit != -int64(WelcomeCredit) || credit != int64(WelcomeCredit) || after != int64(WelcomeCredit) {
		t.Fatalf("welcome credit %s: %s %s by %v from %s, %d / %d → %d", ref, kind, status, initiator, treasury, debit, credit, after)
	}
	var audited int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE (action = 'account_opened' AND target_id = $1) OR (action = 'welcome_credit' AND details->>'reference' = $2)`,
		acct.ID.String(), ref).Scan(&audited)
	if audited != 2 {
		t.Fatalf("%d audit entries, want account_opened and welcome_credit", audited)
	}

	// A second approval pays nothing: the service says so, and the database refuses a second account.
	err = db.WithTx(ctx, pool, func(q *store.Queries) error {
		_, err := New(testKey).Open(ctx, q, Opening{UserID: acct.UserID.UUID, FullName: "Asha Verma", ApprovedBy: manager.ID, ApproverRole: "manager"})
		return err
	})
	if !errors.Is(err, ErrAlreadyOpen) {
		t.Fatalf("second open: %v, want ErrAlreadyOpen", err)
	}
	_, err = store.New(pool).CreateAccount(ctx, store.CreateAccountParams{UserID: acct.UserID, AccountNumber: NewNumber(), Handle: acct.Handle, Type: "savings"})
	if pgCode(err) != "23505" {
		t.Fatalf("direct second savings insert: %v, want unique_violation", err)
	}
}

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

var errRollback = errors.New("rollback")

// inRollback runs fn in a transaction that is always rolled back; tx is
// there for test-only setup statements.
func inRollback(t *testing.T, pool *pgxpool.Pool, fn func(tx pgx.Tx, q *store.Queries) error) error {
	t.Helper()
	var got error
	err := pgx.BeginFunc(context.Background(), pool, func(tx pgx.Tx) error {
		got = fn(tx, store.New(tx))
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatal(err)
	}
	return got
}

// move inserts a completed transfer and posts it, in q's transaction. The
// kind is cash_deposit only because a "transfer" needs a payee.
func move(ctx context.Context, q *store.Queries, by uuid.UUID, from, to store.Account, amount money.Paise) error {
	tr, err := insertCompleted(ctx, q, store.InsertCompletedTransferParams{Kind: "cash_deposit", FromAccountID: from.ID, ToAccountID: to.ID,
		InitiatedBy: by, AmountPaise: int64(amount)})
	if err != nil {
		return err
	}
	return Post(ctx, q, tr)
}

func TestPostRefusesWhatItMustNot(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	m := newUser(t, pool, "manager")
	a, b := opened(t, pool, m), opened(t, pool, m)

	if err := inRollback(t, pool, func(_ pgx.Tx, q *store.Queries) error { return move(ctx, q, m.ID, a, b, WelcomeCredit+1) }); !errors.Is(err, ErrInsufficientFunds) {
		t.Errorf("overdraft: %v", err)
	}
	if err := inRollback(t, pool, func(_ pgx.Tx, q *store.Queries) error { return move(ctx, q, m.ID, a, b, WelcomeCredit) }); err != nil {
		t.Errorf("spending the whole balance: %v", err)
	}
	for _, status := range []string{"frozen", "closed"} {
		for name, target := range map[string]store.Account{"source": a, "destination": b} {
			err := inRollback(t, pool, func(tx pgx.Tx, q *store.Queries) error {
				if _, err := tx.Exec(ctx, "UPDATE accounts SET status = $2 WHERE id = $1", target.ID, status); err != nil {
					return err
				}
				return move(ctx, q, m.ID, a, b, 100)
			})
			if !errors.Is(err, ErrAccountInactive) {
				t.Errorf("%s %s: %v, want ErrAccountInactive", status, name, err)
			}
		}
	}
	if err := inRollback(t, pool, func(_ pgx.Tx, q *store.Queries) error {
		return Post(ctx, q, store.Transfer{ID: uuid.New(), FromAccountID: a.ID, ToAccountID: b.ID, AmountPaise: 100, Status: "awaiting_otp"})
	}); !errors.Is(err, errNotCompleted) {
		t.Errorf("unconfirmed transfer posted: %v", err)
	}
	if err := inRollback(t, pool, func(_ pgx.Tx, q *store.Queries) error {
		if err := q.SetBalance(ctx, store.SetBalanceParams{ID: b.ID, BalancePaise: math.MaxInt64 - 50}); err != nil {
			return err
		}
		return move(ctx, q, m.ID, a, b, 100)
	}); !errors.Is(err, money.ErrOverflow) {
		t.Errorf("credit past MaxInt64: %v, want ErrOverflow", err)
	}

	// Nothing above was committed.
	var entries int
	_ = pool.QueryRow(ctx, "SELECT count(*) FROM ledger_entries WHERE account_id IN ($1, $2)", a.ID, b.ID).Scan(&entries)
	if entries != 2 { // the two welcome credits
		t.Fatalf("%d ledger rows, want only the two welcome credits", entries)
	}
}

// Opposite transfers between the same two accounts, plus treasury credits,
// all at once on a 5-connection pool: no deadlock, no lost update, and the
// final balances are exact.
func TestConcurrentPostsKeepExactBalances(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	m := newUser(t, pool, "manager")
	a, b := opened(t, pool, m), opened(t, pool, m)
	treasury, err := store.New(pool).TreasuryAccount(ctx)
	if err != nil {
		t.Fatal(err)
	}

	const n = 300
	want := map[uuid.UUID]money.Paise{a.ID: WelcomeCredit, b.ID: WelcomeCredit}
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		from, to := a, b
		switch i % 3 {
		case 1:
			from, to = b, a
		case 2:
			from = treasury
		}
		amount := money.Paise(100 * (i%7 + 1))
		if from.ID != treasury.ID {
			want[from.ID] -= amount
		}
		want[to.ID] += amount
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- db.WithTx(ctx, pool, func(q *store.Queries) error { return move(ctx, q, m.ID, from, to, amount) })
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent post failed (40P01 = deadlock): %v", err)
		}
	}
	for id, w := range want {
		var got int64
		_ = pool.QueryRow(ctx, "SELECT balance_paise FROM accounts WHERE id = $1", id).Scan(&got)
		if money.Paise(got) != w {
			t.Errorf("account balance %s, want %s", money.Paise(got), w)
		}
	}
	assertReconciles(t, pool)
}

func TestReconcileFindsTampering(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	m := newUser(t, pool, "manager")
	a := opened(t, pool, m)
	var tr uuid.UUID
	_ = pool.QueryRow(ctx, "SELECT id FROM transfers WHERE to_account_id = $1", a.ID).Scan(&tr)

	other := opened(t, pool, m)
	for name, setup := range map[string]struct {
		sql  string
		args []any
	}{
		"balance edited without a ledger row": {"UPDATE accounts SET balance_paise = balance_paise + 1 WHERE id = $1", []any{a.ID}},
		"third ledger row on a transfer":      {"INSERT INTO ledger_entries (transfer_id, account_id, amount_paise, balance_after_paise) VALUES ($1, $2, 5, 0)", []any{tr, other.ID}},
		"rows on an unposted transfer":        {"UPDATE transfers SET status = 'failed' WHERE id = $1", []any{tr}},
	} {
		r := Report{}
		_ = inRollback(t, pool, func(tx pgx.Tx, q *store.Queries) (err error) {
			if _, err = tx.Exec(ctx, setup.sql, setup.args...); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			r, err = Reconcile(ctx, q)
			return err
		})
		if r.OK() {
			t.Errorf("%s: not reported", name)
		}
	}
}

// The whole ledger reconciles. Run it on its own after
// the full suite too (go test -run TestWholeLedgerReconciles ./internal/accounts/).
func TestWholeLedgerReconciles(t *testing.T) {
	assertReconciles(t, testPool(t))
}

func assertReconciles(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	r, err := Reconcile(context.Background(), store.New(pool))
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() {
		t.Fatalf("ledger out of balance: %d accounts %+v, %d transfers %+v", len(r.Accounts), r.Accounts, len(r.Transfers), r.Transfers)
	}
}
