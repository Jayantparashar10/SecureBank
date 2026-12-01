package transfers

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/payees"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/money"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

var auditKey = testdb.AuditKey

type fixture struct {
	pool     *pgxpool.Pool
	payer    uuid.UUID
	from, to store.Account
	payeeID  uuid.UUID
	approver uuid.UUID
}

func newUser(t *testing.T, pool *pgxpool.Pool, role string) uuid.UUID {
	t.Helper()
	u, err := store.New(pool).CreateUser(context.Background(), store.CreateUserParams{CustomerID: testdb.CustomerID(t, pool), Role: role,
		FullName: "Asha Verma", Email: "transfer." + crypto.RandomDigits(10) + "@example.test", Mobile: "9876543210", PasswordHash: "not-a-real-hash"})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// setup: a payer and a payee, each with ₹10,000 (the welcome credit), and an active payee.
func setup(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f := fixture{pool: pool, approver: newUser(t, pool, "manager")}
	open := func(user uuid.UUID) store.Account {
		var a store.Account
		if err := db.WithTx(ctx, pool, func(q *store.Queries) (err error) {
			a, err = accounts.New(auditKey).Open(ctx, q, accounts.Opening{UserID: user, FullName: "Asha Verma", ApprovedBy: f.approver, ApproverRole: "manager"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	f.payer = newUser(t, pool, "customer")
	f.from, f.to = open(f.payer), open(newUser(t, pool, "customer"))
	if err := pool.QueryRow(ctx, `INSERT INTO payees (owner_user_id, payee_account_id, nickname, status, active_at)
	    VALUES ($1, $2, 'Test', 'active', now() - interval '1 day') RETURNING id`, f.payer, f.to.ID).Scan(&f.payeeID); err != nil {
		t.Fatal(err)
	}
	return f
}

// drafts inserts n transfers already waiting for their code (test setup: the
// PIN and code steps are tested over HTTP).
func (f fixture) drafts(t *testing.T, n int, amount money.Paise) []uuid.UUID {
	t.Helper()
	ids := make([]uuid.UUID, n)
	for i := range ids {
		if err := f.pool.QueryRow(context.Background(), `INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by,
		    amount_paise, status, idempotency_key, expires_at) VALUES ($1, 'transfer', $2, $3, $4, $5, $6, 'awaiting_otp', $7, now() + interval '10 minutes')
		    RETURNING id`, accounts.NewReference(), f.from.ID, f.to.ID, f.payeeID, f.payer, int64(amount), uuid.New()).Scan(&ids[i]); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// settleAll confirms every draft at once (the locked part of /confirm).
func (f fixture) settleAll(t *testing.T, svc *Service, ids []uuid.UUID) map[string]int {
	t.Helper()
	ctx := context.Background()
	var mu sync.Mutex
	outcomes := map[string]int{}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := db.WithTx(ctx, f.pool, func(q *store.Queries) error {
				tr, err := q.LockOwnTransfer(ctx, store.LockOwnTransferParams{ID: id, InitiatedBy: f.payer, Status: "awaiting_otp"})
				if err != nil {
					return err
				}
				r, err := svc.Settle(ctx, q, tr, f.payer, "customer", false)
				mu.Lock()
				outcomes[r.Status]++
				mu.Unlock()
				return err
			})
			if err != nil {
				t.Errorf("settle: %v", err)
			}
		}()
	}
	wg.Wait()
	return outcomes
}

func (f fixture) balance(t *testing.T, a store.Account) money.Paise {
	var b int64
	if err := f.pool.QueryRow(context.Background(), "SELECT balance_paise FROM accounts WHERE id = $1", a.ID).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return money.Paise(b)
}

func service(f fixture, l Limits) *Service {
	return New(Deps{Pool: f.pool, Payees: payees.New(payees.Deps{Pool: f.pool}), AuditKey: auditKey, Limits: l})
}

// 500 concurrent confirms from one account leave the exact expected
// balance. ₹30 × 500 is more than the ₹10,000 balance: exactly 333 complete,
// the rest fail, and no paisa is lost or created.
func TestFiveHundredConcurrentConfirms(t *testing.T) {
	f := setup(t)
	ids := f.drafts(t, 500, 30_00)
	got := f.settleAll(t, service(f, Limits{PerTransfer: 25_000_00, Daily: 1 << 50, Hourly: 1000}), ids)
	if got["completed"] != 333 || got["failed"] != 167 {
		t.Fatalf("outcomes %v, want 333 completed and 167 failed", got)
	}
	if b := f.balance(t, f.from); b != 10_00 {
		t.Fatalf("payer balance %s, want 10.00", b)
	}
	if b := f.balance(t, f.to); b != 10_000_00+333*30_00 {
		t.Fatalf("payee balance %s, want %s", b, money.Paise(10_000_00+333*30_00))
	}
	var rows int
	_ = f.pool.QueryRow(context.Background(), "SELECT count(*) FROM ledger_entries WHERE transfer_id = ANY($1)", ids).Scan(&rows)
	if rows != 2*333 {
		t.Fatalf("%d ledger rows, want %d", rows, 2*333)
	}
	r, err := accounts.Reconcile(context.Background(), store.New(f.pool))
	if err != nil || !r.OK() {
		t.Fatalf("reconcile: %v %+v", err, r)
	}
}

// The limits are re-checked under the account lock, so simultaneous
// confirmations can't all slip under them.
func TestLimitsHoldUnderConcurrency(t *testing.T) {
	f := setup(t)
	got := f.settleAll(t, service(f, Limits{PerTransfer: 25_000_00, Daily: 300_00, Hourly: 1000}), f.drafts(t, 20, 30_00))
	if got["completed"] != 10 || got["failed"] != 10 {
		t.Fatalf("daily limit ₹300 with 20 × ₹30: %v, want 10 completed", got)
	}
	f2 := setup(t)
	got = f2.settleAll(t, service(f2, Limits{PerTransfer: 25_000_00, Daily: 1 << 50, Hourly: 3}), f2.drafts(t, 10, 1_00))
	if got["completed"] != 3 || got["failed"] != 7 {
		t.Fatalf("hourly limit 3 with 10 transfers: %v, want 3 completed", got)
	}
}

func TestDayStartsAtMidnightIST(t *testing.T) {
	f := setup(t)
	svc := service(f, Limits{PerTransfer: 25_000_00, Daily: 100_00, Hourly: 1000})
	// A ₹100 transfer at 23:50 IST yesterday doesn't count towards today; one at 00:10 IST today does.
	now := time.Now().In(ist)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, ist)
	ctx := context.Background()
	insertHeld := func(at time.Time) {
		if _, err := f.pool.Exec(ctx, `INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by, amount_paise,
		    status, hold_reason, idempotency_key, created_at, decided_at) VALUES ($1, 'transfer', $2, $3, $4, $5, 10000, 'held', 'test', $6, $7, $7)`,
			accounts.NewReference(), f.from.ID, f.to.ID, f.payeeID, f.payer, uuid.New(), at); err != nil {
			t.Fatal(err)
		}
	}
	insertHeld(midnight.Add(-10 * time.Minute))
	q := store.New(f.pool)
	if err := svc.usage(ctx, q, f.payer, uuid.Nil, 100_00); err != nil {
		t.Fatalf("yesterday's transfer counted: %v", err)
	}
	insertHeld(midnight.Add(10 * time.Minute))
	if err := svc.usage(ctx, q, f.payer, uuid.Nil, 1); err != errDaily {
		t.Fatalf("today's transfer not counted: %v", err)
	}
}

// Drafts made just before midnight IST and confirmed after it count towards
// the day the money moves: confirming them can't reach past the new day's limit.
func TestDraftsFromBeforeMidnightCountTowardsTheDayTheyMove(t *testing.T) {
	f := setup(t)
	svc := service(f, Limits{PerTransfer: 100_00, Daily: 100_00, Hourly: 100})
	ids := f.drafts(t, 2, 100_00)
	y, m, d := time.Now().In(ist).Date()
	lastNight := time.Date(y, m, d, 0, 0, 0, 0, ist).Add(-5 * time.Minute) // 23:55 IST yesterday
	if _, err := f.pool.Exec(context.Background(), "UPDATE transfers SET created_at = $2 WHERE id = ANY($1)", ids, lastNight); err != nil {
		t.Fatal(err)
	}
	if got := f.settleAll(t, svc, ids); got["completed"] != 1 || got["failed"] != 1 {
		t.Errorf("two ₹100 drafts from yesterday confirmed today under a ₹100 daily limit: %v, want 1 completed, 1 failed", got)
	}
	// And a draft made today is refused too: today's ₹100 is used up.
	if got := f.settleAll(t, svc, f.drafts(t, 1, 100_00)); got["completed"] != 0 {
		t.Errorf("a third ₹100 today: %v, want none completed", got)
	}
}

// GET /limits reports what the limit checks count: completed and held
// transfers decided today (India day) and in the last hour. The remaining
// amount and the percentage are computed on the server.
func TestUsageReportsWhatTheLimitsCount(t *testing.T) {
	f := setup(t)
	svc := service(f, Limits{PerTransfer: 25_000_00, Daily: 300_00, Hourly: 5})
	ctx := context.Background()
	decided := func(status string, amount money.Paise) {
		if _, err := f.pool.Exec(ctx, `INSERT INTO transfers (reference, kind, from_account_id, to_account_id, payee_id, initiated_by, amount_paise,
		    status, hold_reason, idempotency_key, decided_at) VALUES ($1, 'transfer', $2, $3, $4, $5, $6, $7, 'test', $8, now())`,
			accounts.NewReference(), f.from.ID, f.to.ID, f.payeeID, f.payer, int64(amount), status, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want LimitUsage) {
		t.Helper()
		got, err := svc.Usage(ctx, f.payer)
		if err != nil || got != want {
			t.Fatalf("usage = %+v, %v; want %+v", got, err, want)
		}
	}
	base := LimitUsage{PerTransfer: 25_000_00, Daily: 300_00, HourlyMax: 5}

	fresh := base
	fresh.DailyRemaining = 300_00
	check(fresh)

	decided("held", 100_00)
	decided("awaiting_otp", 50_00) // drafts don't count (held stands for completed: both count, and held needs no ledger rows)
	partial := base
	partial.UsedToday, partial.DailyRemaining, partial.DailyUsedPercent, partial.TransfersThisHour = 100_00, 200_00, 33, 1 // 33.3…% rounds down
	check(partial)

	// A released hold skips the limits, so today's total can pass the limit.
	decided("held", 250_00)
	over := base
	over.UsedToday, over.DailyRemaining, over.DailyUsedPercent, over.TransfersThisHour = 350_00, 0, 100, 2
	check(over)
}
