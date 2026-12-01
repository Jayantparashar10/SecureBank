package transfers

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"

	"securebank/internal/accounts"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/money"
	"securebank/internal/store"
)

func TestOverEightyPercent(t *testing.T) {
	for _, c := range []struct {
		amount, balance money.Paise
		want            bool
	}{
		{8_000_00, 10_000_00, false}, // exactly 80%
		{8_000_01, 10_000_00, true},
		{5, 6, true},  // 83%
		{4, 5, false}, // 80%
		{1, 1, true},
		{1, 0, true},
		{25_000_00, math.MaxInt64, false}, // no overflow
		{999_999_999, math.MaxInt64 / 4, false},
	} {
		if got := overEightyPercent(c.amount, c.balance); got != c.want {
			t.Errorf("overEightyPercent(%d, %d) = %v, want %v", c.amount, c.balance, got, c.want)
		}
	}
}

// Each rule has one test that triggers it and one that just misses it (by one
// paisa, or by the edge of its time window).
func TestFraudRules(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)
	type setupFn func(t *testing.T, f fixture)
	payeeActive := func(at time.Time) setupFn {
		return func(t *testing.T, f fixture) {
			if _, err := f.pool.Exec(ctx, "UPDATE payees SET active_at = $2 WHERE id = $1", f.payeeID, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	deviceAt := func(at time.Time) setupFn {
		return func(t *testing.T, f fixture) {
			if _, err := f.pool.Exec(ctx, "INSERT INTO devices (user_id, cookie_hash, label, created_at) VALUES ($1, $2, 'Test', $3)",
				f.payer, crypto.RandomBytes(32), at); err != nil {
				t.Fatal(err)
			}
		}
	}
	deposit := func(amount money.Paise) setupFn { // keeps the first rules from also matching "most of the balance"
		return func(t *testing.T, f fixture) {
			if err := db.WithTx(ctx, f.pool, func(q *store.Queries) error {
				_, err := accounts.Deposit(ctx, q, f.from.ID, amount, f.approver)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	spend := func(amount money.Paise) setupFn { // lowers the balance through the ledger
		return func(t *testing.T, f fixture) {
			if r := f.settleOne(t, service(f, DefaultLimits).withNow(now), amount); r.Status != "completed" {
				t.Fatalf("spend: %+v", r)
			}
		}
	}
	for _, c := range []struct {
		name   string
		setup  []setupFn
		amount money.Paise
		want   string // hold reason, "" = completed
	}{
		{"new payee: triggers", []setupFn{deposit(10_000_00), payeeActive(now.Add(-newPayeeWindow + time.Second))}, 10_000_01, HoldNewPayee},
		{"new payee: amount just misses", []setupFn{deposit(10_000_00), payeeActive(now.Add(-time.Minute))}, 10_000_00, ""},
		{"new payee: 24 h just passed", []setupFn{deposit(10_000_00), payeeActive(now.Add(-newPayeeWindow))}, 10_000_01, ""},

		{"most of balance: triggers", nil, 8_000_01, HoldMostOfBalance},
		{"most of balance: share just misses (exactly 80%)", nil, 8_000_00, ""},
		{"most of balance: amount just misses (₹5,000 of ₹6,000)", []setupFn{spend(4_000_00)}, 5_000_00, ""},
		{"most of balance: ₹5,000.01 of ₹6,000", []setupFn{spend(4_000_00)}, 5_000_01, HoldMostOfBalance},

		{"new device: triggers", []setupFn{deviceAt(now.Add(-newDeviceWindow + time.Second))}, 5_000_01, HoldNewDevice},
		{"new device: amount just misses", []setupFn{deviceAt(now.Add(-time.Minute))}, 5_000_00, ""},
		{"new device: 1 h just passed", []setupFn{deviceAt(now.Add(-newDeviceWindow))}, 5_000_01, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			for _, s := range c.setup {
				s(t, f)
			}
			before := f.balance(t, f.from)
			r := f.settleOne(t, service(f, DefaultLimits).withNow(now), c.amount)
			var hold *string
			var rows int
			_ = f.pool.QueryRow(ctx, "SELECT hold_reason FROM transfers WHERE reference = $1", r.Reference).Scan(&hold)
			_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM ledger_entries l JOIN transfers t ON t.id = l.transfer_id WHERE t.reference = $1", r.Reference).Scan(&rows)
			switch {
			case c.want == "" && (r.Status != "completed" || hold != nil || rows != 2 || f.balance(t, f.from) != before-c.amount):
				t.Fatalf("want completed: %+v, hold %v, %d ledger rows", r, hold, rows)
			case c.want != "" && (r.Status != "held" || hold == nil || *hold != c.want || rows != 0 || f.balance(t, f.from) != before || r.NewBalance != before):
				t.Fatalf("want held (%s): %+v, hold %v, %d ledger rows, balance %s", c.want, r, hold, rows, f.balance(t, f.from))
			}
		})
	}
}

func (s *Service) withNow(now time.Time) *Service {
	s.Now = func() time.Time { return now }
	return s
}

// settleOne confirms one new transfer of amount (the locked part of /confirm).
func (f fixture) settleOne(t *testing.T, svc *Service, amount money.Paise) Result {
	t.Helper()
	ctx := context.Background()
	id := f.drafts(t, 1, amount)[0]
	var r Result
	if err := db.WithTx(ctx, f.pool, func(q *store.Queries) error {
		tr, err := q.LockOwnTransfer(ctx, store.LockOwnTransferParams{ID: id, InitiatedBy: f.payer, Status: "awaiting_otp"})
		if err != nil {
			return err
		}
		r, err = svc.Settle(ctx, q, tr, f.payer, "customer", false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

// A release skips the fraud rules and the limits but re-checks the balance.
func TestReleaseRechecksTheBalance(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	svc := service(f, DefaultLimits)
	held := f.settleOne(t, svc, 8_000_01) // most of the balance
	if held.Status != "held" {
		t.Fatalf("not held: %+v", held)
	}
	release := func(svc *Service) Result {
		var r Result
		if err := db.WithTx(ctx, f.pool, func(q *store.Queries) error {
			var id uuid.UUID
			if err := f.pool.QueryRow(ctx, "SELECT id FROM transfers WHERE reference = $1", held.Reference).Scan(&id); err != nil {
				return err
			}
			tr, err := q.LockHeldTransfer(ctx, id)
			if err != nil {
				return err
			}
			r, err = svc.Settle(ctx, q, tr, f.approver, "manager", true)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	// Spend ₹2,000 meanwhile: ₹8,000.01 no longer fits in ₹8,000.
	if r := f.settleOne(t, svc, 2_000_00); r.Status != "completed" {
		t.Fatalf("spend: %+v", r)
	}
	if r := release(service(f, Limits{PerTransfer: 25_000_00, Daily: 1, Hourly: 1})); r.Status != "failed" || r.Failure != errBalance {
		t.Fatalf("release with ₹8,000 left = %+v, want failed (balance)", r)
	}
	if b := f.balance(t, f.from); b != 8_000_00 {
		t.Fatalf("balance %s after a failed release", b)
	}
}

// Releasing ignores the rules that held it and the limits it already counted towards.
func TestReleaseCompletesAHeldTransfer(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	held := f.settleOne(t, service(f, DefaultLimits), 8_000_01)
	var id uuid.UUID
	_ = f.pool.QueryRow(ctx, "SELECT id FROM transfers WHERE reference = $1", held.Reference).Scan(&id)
	strict := service(f, Limits{PerTransfer: 25_000_00, Daily: 1, Hourly: 1}) // the limits would refuse it now
	var r Result
	if err := db.WithTx(ctx, f.pool, func(q *store.Queries) error {
		tr, err := q.LockHeldTransfer(ctx, id)
		if err != nil {
			return err
		}
		r, err = strict.Settle(ctx, q, tr, f.approver, "manager", true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var hold string
	_ = f.pool.QueryRow(ctx, "SELECT hold_reason FROM transfers WHERE id = $1", id).Scan(&hold)
	if r.Status != "completed" || r.NewBalance != 1_999_99 || f.balance(t, f.from) != 1_999_99 || hold != HoldMostOfBalance {
		t.Fatalf("release = %+v, balance %s, hold reason %q", r, f.balance(t, f.from), hold)
	}
}
