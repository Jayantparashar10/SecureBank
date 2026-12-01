package pin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

// Every weak pattern has a case.
func TestWeakPatterns(t *testing.T) {
	const mobile = "9811357924"
	weak := map[string][]string{
		"all the same digit": {"000000", "111111", "555555", "999999"},
		"ascending run":      {"012345", "123456", "234567", "345678", "456789"},
		"descending run":     {"987654", "876543", "765432", "654321", "543210"},
		"repeated pair":      {"121212", "909090", "010101", "474747"},
		"repeated triple":    {"123123", "908908", "100100", "727727"},
		"last 6 of mobile":   {"357924"},
		"not 6 digits":       {"", "12345", "1234567", "12345a", "١٢٣٤٥٦"},
	}
	for name, pins := range weak {
		for _, p := range pins {
			if !Weak(p, mobile) {
				t.Errorf("%s: %q accepted", name, p)
			}
		}
	}
	for _, p := range []string{"135790", "890123", "102938", "112233", "123321", "246813", "924357"} {
		if Weak(p, mobile) {
			t.Errorf("%q rejected, but matches no rule", p)
		}
	}
}

// TestWeakCountIsExact checks every possible PIN: 100 repeated pairs + 1,000
// repeated triples − 10 counted twice (all-same) + 10 runs = 1,100.
func TestWeakCountIsExact(t *testing.T) {
	n := 0
	for i := range 1_000_000 {
		if Weak(fmt.Sprintf("%06d", i), "") {
			n++
		}
	}
	if n != 1100 {
		t.Fatalf("%d weak PINs, want 1100", n)
	}
	if Weak("357924", "") || !Weak("357924", "9811357924") {
		t.Fatal("mobile rule applies only with the user's mobile")
	}
}

// ---- Storage and the 3-attempt lock (real Postgres) ----

var pepper = bytes.Repeat([]byte{5}, 32)

func setup(t *testing.T) (*Service, *pgxpool.Pool, uuid.UUID) {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	u, err := store.New(pool).CreateUser(context.Background(), store.CreateUserParams{
		CustomerID: testdb.CustomerID(t, pool), Role: "customer", FullName: "Pin Tester",
		Email: "pin." + crypto.RandomDigits(10) + "@example.test", Mobile: "9811357924", PasswordHash: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	return New(pool, pepper), pool, u.ID
}

func status(err error) int {
	var e *httpx.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func TestSetStoresAPepperedHashOnce(t *testing.T) {
	s, pool, id := setup(t)
	ctx := context.Background()
	if err := s.Set(ctx, id, "135790"); err != nil {
		t.Fatal(err)
	}
	var hash string
	_ = pool.QueryRow(ctx, "SELECT pin_hash FROM transaction_pins WHERE user_id = $1", id).Scan(&hash)
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") || strings.Contains(hash, "135790") {
		t.Fatalf("stored %q", hash)
	}
	if ok, _ := crypto.VerifyPIN(pepper, "135790", hash); !ok {
		t.Fatal("hash does not verify with the pepper")
	}
	if ok, _ := crypto.VerifyPIN(bytes.Repeat([]byte{6}, 32), "135790", hash); ok {
		t.Fatal("hash verifies without the right pepper: a stolen database would be enough")
	}
	if err := s.Set(ctx, id, "246813"); !errors.Is(err, ErrAlready) {
		t.Fatalf("second Set: %v, want ErrAlready", err)
	}
}

// The 3rd wrong PIN returns 423.
func TestThirdWrongPINLocks(t *testing.T) {
	s, _, id := setup(t)
	ctx := context.Background()
	if err := s.Verify(ctx, id, "135790"); !errors.Is(err, ErrNotSet) {
		t.Fatalf("no PIN yet: %v", err)
	}
	_ = s.Set(ctx, id, "135790")

	if err := s.Verify(ctx, id, "135790"); err != nil {
		t.Fatalf("right PIN: %v", err)
	}
	for i, want := range []string{"2 attempts left", "1 attempt left"} {
		err := s.Verify(ctx, id, "000000")
		var e *httpx.Error
		if !errors.As(err, &e) || e.Status != http.StatusUnprocessableEntity || !strings.Contains(e.Fields["pin"], want) {
			t.Fatalf("wrong PIN %d: %v, want 422 %q", i+1, err, want)
		}
	}
	if err := s.Verify(ctx, id, "000000"); status(err) != http.StatusLocked || !errors.Is(err, ErrLocked) {
		t.Fatalf("3rd wrong PIN: %v, want 423", err)
	}
	if err := s.Verify(ctx, id, "135790"); !errors.Is(err, ErrLocked) {
		t.Fatalf("right PIN while locked: %v, want 423", err)
	}
}

func TestRightPINResetsTheCount(t *testing.T) {
	s, _, id := setup(t)
	ctx := context.Background()
	_ = s.Set(ctx, id, "135790")
	for range 2 {
		_ = s.Verify(ctx, id, "000000")
	}
	if err := s.Verify(ctx, id, "135790"); err != nil {
		t.Fatalf("right PIN after 2 wrong: %v", err)
	}
	if err := s.Verify(ctx, id, "000000"); status(err) != http.StatusUnprocessableEntity {
		t.Fatalf("wrong PIN after a reset: %v, want 422 (count restarted)", err)
	}
}

func TestConcurrentGuessesGetAtMostThreeChecks(t *testing.T) {
	s, pool, id := setup(t)
	ctx := context.Background()
	_ = s.Set(ctx, id, "135790")

	var mu sync.Mutex
	got := map[int]int{}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.Verify(ctx, id, fmt.Sprintf("2468%02d", i)) // all wrong
			mu.Lock()
			got[status(err)]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	// Two wrong answers, then the lock for the 3rd and every other request.
	if got[http.StatusUnprocessableEntity] != 2 || got[http.StatusLocked] != 10 {
		t.Fatalf("results %v, want 2×422 and 10×423", got)
	}
	var n int
	_ = pool.QueryRow(ctx, "SELECT failed_count FROM transaction_pins WHERE user_id = $1", id).Scan(&n)
	if n != MaxAttempts {
		t.Fatalf("failed_count = %d, want 3", n)
	}
}
