// Package testdb gives integration tests a real Postgres at the latest schema.
// Only _test.go files import it, so it is never linked into the service.
//
// Local URLs (docker compose):
//
//	TEST_DATABASE_URL         sb_migrator on securebank_test: migrates the shared test database
//	TEST_APP_DATABASE_URL     sb_app on securebank_test: what tests run queries as
//	TEST_MIGRATE_DATABASE_URL sb_migrator on securebank_migrate_test: only the
//	                          up/down migration test, which drops every table
//	TEST_CRON_DATABASE_URL    sb_migrator on securebank_cron_test, and
//	TEST_CRON_APP_DATABASE_URL sb_app there: only the cron cleanup test, which
//	                          cleans whole tables
package testdb

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver for goose
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"securebank/internal/platform/crypto"
)

const (
	MigratorEnv = "TEST_DATABASE_URL"
	AppEnv      = "TEST_APP_DATABASE_URL"
	MigrateEnv  = "TEST_MIGRATE_DATABASE_URL"
	CronEnv     = "TEST_CRON_DATABASE_URL"
	CronAppEnv  = "TEST_CRON_APP_DATABASE_URL"
)

// URL returns the env var's value, or skips the test when it is unset.
func URL(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Skipf("%s not set; start docker compose and set it to run database tests", key)
	}
	return v
}

// Provider returns a goose provider for databaseURL. A Postgres session lock
// makes concurrent Up calls from parallel test packages safe.
func Provider(t *testing.T, databaseURL string) *goose.Provider {
	t.Helper()
	sqlDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		t.Fatal(err)
	}
	_, file, _, _ := runtime.Caller(0)
	migrations := os.DirFS(filepath.Join(filepath.Dir(file), "..", "..", "db", "migrations"))

	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations, goose.WithSessionLocker(locker))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// AppURL migrates the shared test database to the latest schema and returns
// the URL for the runtime role, sb_app.
func AppURL(t *testing.T) string {
	t.Helper()
	if _, err := Provider(t, URL(t, MigratorEnv)).Up(context.Background()); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	return URL(t, AppEnv)
}

// CronAppURL migrates the cron test's own database and returns the URL for sb_app there.
func CronAppURL(t *testing.T) string {
	t.Helper()
	if _, err := Provider(t, URL(t, CronEnv)).Up(context.Background()); err != nil {
		t.Fatalf("migrate cron test database: %v", err)
	}
	return URL(t, CronAppEnv)
}

// AuditKey is the AUDIT_HMAC_KEY every test uses, so the shared test
// database's audit chain verifies as a whole.
var AuditKey = bytes.Repeat([]byte{6}, 32)

// Querier is a pool, connection or transaction.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// CustomerID returns an "SB" + 8 digits ID that no user has yet. The shared
// test database keeps every run's users (their audit and ledger rows can't be
// deleted), so a random ID alone collides more often as it grows.
func CustomerID(t testing.TB, db Querier) string {
	t.Helper()
	for range 100 {
		id := "SB" + crypto.RandomDigits(8)
		var taken bool
		if err := db.QueryRow(context.Background(), "SELECT EXISTS (SELECT 1 FROM users WHERE customer_id = $1)", id).Scan(&taken); err != nil {
			t.Fatal(err)
		}
		if !taken {
			return id
		}
	}
	t.Fatal("testdb: no free customer ID")
	return ""
}
