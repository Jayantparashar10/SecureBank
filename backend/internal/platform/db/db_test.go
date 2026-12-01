package db

// Integration tests against a real Postgres (never mocks: the constraints and
// grants are what is being tested). Connection settings: see internal/testdb.

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/store"
	"securebank/internal/testdb"
)

func appPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatalf("open app pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func countTables(t *testing.T, databaseURL string) int {
	t.Helper()
	sqlDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()
	var n int
	err = sqlDB.QueryRow(`SELECT count(*) FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'goose_db_version'`).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Runs in its own database because it drops every table.
func TestMigrationsUpDownUp(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t, testdb.MigrateEnv)
	p := testdb.Provider(t, url)

	if _, err := p.DownTo(ctx, 0); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if n := countTables(t, url); n != 0 {
		t.Fatalf("after reset: %d tables, want 0", n)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("up on a fresh database: %v", err)
	}
	if n := countTables(t, url); n != 20 {
		t.Fatalf("after up: %d tables, want 20", n)
	}
	if _, err := p.DownTo(ctx, 0); err != nil {
		t.Fatalf("down: %v", err)
	}
	if n := countTables(t, url); n != 0 {
		t.Fatalf("after down: %d tables, want 0", n)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

func TestOpenAppliesPoolSettings(t *testing.T) {
	pool := appPool(t)

	if got := pool.Config().MaxConns; got != 5 {
		t.Errorf("MaxConns = %d, want 5", got)
	}
	var timeout string
	if err := pool.QueryRow(context.Background(), "SHOW statement_timeout").Scan(&timeout); err != nil {
		t.Fatal(err)
	}
	if timeout != "5s" {
		t.Errorf("statement_timeout = %q, want 5s", timeout)
	}
}

var errRollback = errors.New("rollback test transaction")

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func TestDatabaseRejectsNegativeSavingsBalance(t *testing.T) {
	pool := appPool(t)
	ctx := context.Background()

	var insertErr error
	err := WithTx(ctx, pool, func(q *store.Queries) error {
		user, err := q.CreateUser(ctx, store.CreateUserParams{
			CustomerID:   "SB00000001",
			Role:         "customer",
			FullName:     "Test Customer",
			Email:        "test.customer@example.test",
			Mobile:       "9000000001",
			PasswordHash: "not-a-real-hash",
		})
		if err != nil {
			return err
		}
		_, insertErr = q.CreateAccount(ctx, store.CreateAccountParams{
			UserID:        uuid.NullUUID{UUID: user.ID, Valid: true},
			AccountNumber: "000000000001",
			Handle:        pgtype.Text{String: "test0001@securebank", Valid: true},
			Type:          "savings",
			BalancePaise:  -1,
		})
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("transaction: %v", err)
	}
	if code := pgCode(insertErr); code != "23514" { // check_violation
		t.Fatalf("negative savings balance: got %v (code %q), want check_violation", insertErr, code)
	}
}

func TestDatabaseAllowsNegativeTreasuryBalance(t *testing.T) {
	pool := appPool(t)
	ctx := context.Background()

	// The treasury comes from migration 00005 (one per database), so the
	// test drives it negative inside a transaction that is rolled back.
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE accounts SET balance_paise = -1000000 WHERE type = 'treasury'"); err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("treasury may go negative, got: %v", err)
	}
}

func TestAppRoleCannotRewriteHistoryOrChangeSchema(t *testing.T) {
	pool := appPool(t)
	ctx := context.Background()

	for _, stmt := range []string{
		"UPDATE audit_log SET action = 'tampered'",
		"DELETE FROM audit_log",
		"UPDATE ledger_entries SET amount_paise = 1",
		"DELETE FROM ledger_entries",
		"CREATE TABLE sneaky (id int)",
		"DROP TABLE users",
		"DELETE FROM goose_db_version",
	} {
		_, err := pool.Exec(ctx, stmt)
		if code := pgCode(err); code != "42501" { // insufficient_privilege
			t.Errorf("%s: got %v, want permission denied", stmt, err)
		}
	}

	// Reading history is still allowed.
	if _, err := pool.Exec(ctx, "SELECT count(*) FROM audit_log"); err != nil {
		t.Errorf("sb_app should read audit_log: %v", err)
	}
}
