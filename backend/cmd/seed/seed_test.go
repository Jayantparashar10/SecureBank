package main

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"securebank/internal/accounts"
	"securebank/internal/kyc"
	"securebank/internal/pin"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

func TestSeedPostsThroughTheLedgerAndRefusesASecondRun(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	cipher, _ := crypto.NewCipher(bytes.Repeat([]byte{1}, 32))
	pins := pin.New(pool, bytes.Repeat([]byte{4}, 32))
	d := Deps{Pool: pool, AuditKey: testdb.AuditKey, KYC: kyc.New(pool, cipher, testdb.AuditKey), PINs: pins}
	o := Options{Customers: 4, Days: 20, Domain: "seed-" + crypto.RandomDigits(10) + ".example.com"}

	out, err := seed(ctx, d, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Customers) != 4 || out.Transfers == 0 || len(out.Staff) != 3 || len(out.Password) < 20 || len(out.PIN) != 6 {
		t.Fatalf("seeded %+v", out)
	}
	if r, err := accounts.Reconcile(ctx, store.New(pool)); err != nil || !r.OK() {
		t.Fatalf("reconciliation after seeding: %+v, %v", r, err)
	}

	like := "%@" + o.Domain
	var users, active, withTOTP, approved, payees, history, ledgerRows, audited int
	var latest time.Time
	if err := pool.QueryRow(ctx, `SELECT
	    (SELECT count(*) FROM users WHERE email LIKE $1),
	    (SELECT count(*) FROM users WHERE email LIKE $1 AND status = 'active' AND email_verified_at IS NOT NULL),
	    (SELECT count(*) FROM totp_credentials c JOIN users u ON u.id = c.user_id WHERE u.email LIKE $1),
	    (SELECT count(*) FROM kyc_documents k JOIN users u ON u.id = k.user_id WHERE u.email LIKE $1 AND k.status = 'approved'),
	    (SELECT count(*) FROM payees p JOIN users u ON u.id = p.owner_user_id WHERE u.email LIKE $1 AND p.status = 'active'),
	    (SELECT count(*) FROM transfers t JOIN users u ON u.id = t.initiated_by WHERE u.email LIKE $1 AND t.kind = 'transfer' AND t.status = 'completed'),
	    (SELECT count(*) FROM ledger_entries l JOIN transfers t ON t.id = l.transfer_id JOIN users u ON u.id = t.initiated_by WHERE u.email LIKE $1 AND t.kind = 'transfer'),
	    (SELECT count(*) FROM audit_log a JOIN transfers t ON a.target_id = t.id::text JOIN users u ON u.id = t.initiated_by
	        WHERE u.email LIKE $1 AND a.action = 'transfer_completed'),
	    (SELECT max(t.created_at) FROM transfers t JOIN users u ON u.id = t.initiated_by WHERE u.email LIKE $1 AND t.kind = 'transfer')`,
		like).Scan(&users, &active, &withTOTP, &approved, &payees, &history, &ledgerRows, &audited, &latest); err != nil {
		t.Fatal(err)
	}
	switch {
	case users != 7 || active != 7:
		t.Errorf("users %d, active and verified %d; want 7 (3 staff + 4 customers)", users, active)
	case withTOTP != 0:
		t.Errorf("%d seeded users have an authenticator; each enrols at first sign-in", withTOTP)
	case approved != 4 || payees != 12:
		t.Errorf("approved KYC %d (want 4), active payees %d (want 12)", approved, payees)
	case history != out.Transfers || ledgerRows != 2*history || audited != history:
		t.Errorf("transfers %d (reported %d), ledger rows %d, audit entries %d", history, out.Transfers, ledgerRows, audited)
	case !latest.Before(time.Now().UTC().Truncate(24 * time.Hour)):
		t.Errorf("latest transfer %v is not before today (it would use up today's limits)", latest)
	}

	// Each account and its welcome credit are dated before the history, so
	// the statement reads in order; history counts towards no limits today.
	var creditsAfterHistory, undecided int
	if err := pool.QueryRow(ctx, `SELECT
	    (SELECT count(*) FROM transfers w JOIN accounts a ON a.id = w.to_account_id JOIN users u ON u.id = a.user_id
	        WHERE u.email LIKE $1 AND w.kind = 'welcome_credit' AND (w.created_at >= (SELECT min(t.created_at) FROM transfers t
	            WHERE t.kind = 'transfer' AND (t.from_account_id = a.id OR t.to_account_id = a.id)) OR a.created_at > w.created_at)),
	    (SELECT count(*) FROM transfers t JOIN users u ON u.id = t.initiated_by WHERE u.email LIKE $1 AND t.kind = 'transfer' AND t.decided_at IS DISTINCT FROM t.created_at)`,
		like).Scan(&creditsAfterHistory, &undecided); err != nil {
		t.Fatal(err)
	}
	if creditsAfterHistory != 0 || undecided != 0 {
		t.Errorf("%d welcome credits dated after their history, %d history transfers without decided_at", creditsAfterHistory, undecided)
	}

	// The printed PIN and password work for a seeded customer.
	var customer store.User
	if err := pool.QueryRow(ctx, "SELECT id, password_hash FROM users WHERE email = $1", "seed.customer01@"+o.Domain).
		Scan(&customer.ID, &customer.PasswordHash); err != nil {
		t.Fatal(err)
	}
	if err := pins.Verify(ctx, customer.ID, out.PIN); err != nil {
		t.Errorf("printed PIN: %v", err)
	}
	if ok, err := crypto.VerifyPassword(out.Password, customer.PasswordHash); err != nil || !ok {
		t.Errorf("printed password doesn't match: %v", err)
	}

	if _, err := seed(ctx, d, o); !errors.Is(err, errAlreadySeeded) {
		t.Errorf("second run: %v, want errAlreadySeeded", err)
	}
}

func TestHistoryEndsBeforeToday(t *testing.T) {
	now := time.Date(2026, 11, 29, 23, 59, 0, 0, time.UTC)
	start, end := window(now, 90)
	if !end.Equal(time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)) || !start.Equal(end.AddDate(0, 0, -90)) {
		t.Errorf("window = %v .. %v", start, end)
	}
	// The latest planned transfer: the last day of the window, 22:00 at most.
	if last := start.AddDate(0, 0, 89).Add(22 * time.Hour); !last.Before(end) {
		t.Errorf("last day's transfers at %v reach today (%v)", last, end)
	}
}

func TestSeedRefusesProductionWithoutTheFlag(t *testing.T) {
	if refuseProduction("production", false) == nil {
		t.Error("production without --allow-prod was allowed")
	}
	for _, c := range []struct {
		env  string
		flag bool
	}{{"production", true}, {"development", false}, {"preview", false}} {
		if err := refuseProduction(c.env, c.flag); err != nil {
			t.Errorf("%s, --allow-prod=%v: %v", c.env, c.flag, err)
		}
	}
}

// Mobiles stay 10 digits and distinct for any customer count (past 99
// customers too, where the CHECK constraint would catch a bad format).
func TestSeedMobilesFitForLargeRuns(t *testing.T) {
	re := regexp.MustCompile(`^[6-9][0-9]{9}$`)
	seen := map[string]bool{staffMobile(0): true, staffMobile(1): true, staffMobile(2): true}
	for i := 1; i <= 1000; i++ {
		if m := customerMobile(i); !re.MatchString(m) || seen[m] {
			t.Fatalf("customer %d mobile %q is invalid or taken", i, m)
		} else {
			seen[m] = true
		}
	}
}
