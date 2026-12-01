package ratelimit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/testdb"
)

func newLimiter(t *testing.T) *Limiter {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return New(pool)
}

// subject returns a fresh random subject so tests never share counters.
func subject() string { return "test-" + crypto.RandomDigits(12) }

// fixedClock pins the limiter's clock so window boundaries are predictable.
func fixedClock(l *Limiter, at time.Time) *time.Time {
	now := at
	l.now = func() time.Time { return now }
	return &now
}

func isRateLimited(err error) (*httpx.Error, bool) {
	var e *httpx.Error
	if errors.As(err, &e) && e.Code == "rate_limited" {
		return e, true
	}
	return nil, false
}

func TestEachPolicyAllowsItsLimitThenRefuses(t *testing.T) {
	l := newLimiter(t)
	ctx := context.Background()
	for _, p := range Policies {
		t.Run(p.Name, func(t *testing.T) {
			// One minute into a window, so Retry-After has a known value.
			now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC).Add(time.Minute)
			if p.Window == time.Minute {
				now = time.Date(2026, 11, 28, 10, 0, 15, 0, time.UTC)
			}
			fixedClock(l, now)
			s := subject()
			for i := int32(1); i <= p.Limit; i++ {
				if err := l.Allow(ctx, p, s); err != nil {
					t.Fatalf("hit %d of %d refused: %v", i, p.Limit, err)
				}
			}
			e, ok := isRateLimited(l.Allow(ctx, p, s))
			if !ok {
				t.Fatalf("hit %d was allowed, want 429", p.Limit+1)
			}
			windowEnd := now.Truncate(p.Window).Add(p.Window)
			if e.Status != http.StatusTooManyRequests || e.RetryAfter != windowEnd.Sub(now) {
				t.Fatalf("got status %d, retry after %v; want 429, %v", e.Status, e.RetryAfter, windowEnd.Sub(now))
			}
		})
	}
}

func TestSubjectsAndPoliciesAreIndependent(t *testing.T) {
	l := newLimiter(t)
	ctx := context.Background()
	p := Policy{Name: "independence", Limit: 1, Window: time.Hour}

	a, b := subject(), subject()
	if err := l.Allow(ctx, p, a); err != nil {
		t.Fatal(err)
	}
	if _, ok := isRateLimited(l.Allow(ctx, p, a)); !ok {
		t.Fatal("subject a should be limited")
	}
	if err := l.Allow(ctx, p, b); err != nil {
		t.Fatalf("subject b was limited by a's hits: %v", err)
	}
	other := Policy{Name: "independence_other", Limit: 1, Window: time.Hour}
	if err := l.Allow(ctx, other, a); err != nil {
		t.Fatalf("another policy was limited by this one: %v", err)
	}
}

func TestWindowRollsOver(t *testing.T) {
	l := newLimiter(t)
	ctx := context.Background()
	p := Policy{Name: "rollover", Limit: 2, Window: 15 * time.Minute}
	now := fixedClock(l, time.Date(2026, 11, 28, 10, 14, 59, 0, time.UTC))
	s := subject()

	_ = l.Allow(ctx, p, s)
	_ = l.Allow(ctx, p, s)
	e, ok := isRateLimited(l.Allow(ctx, p, s))
	if !ok || e.RetryAfter != time.Second {
		t.Fatalf("third hit at 10:14:59: %v (retry %v), want 429 retry 1s", ok, e)
	}
	*now = time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC)
	if err := l.Allow(ctx, p, s); err != nil {
		t.Fatalf("first hit of the next window refused: %v", err)
	}
}

// Fifty instances hitting at once must let exactly Limit through: the upsert
// is atomic, so there is no read-then-write race.
func TestConcurrentHitsNeverExceedTheLimit(t *testing.T) {
	l := newLimiter(t)
	p := Policy{Name: "concurrency", Limit: 10, Window: time.Hour}
	s := subject()

	var allowed, refused atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := l.Allow(context.Background(), p, s)
			if err == nil {
				allowed.Add(1)
			} else if _, ok := isRateLimited(err); ok {
				refused.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != p.Limit || refused.Load() != 50-p.Limit {
		t.Fatalf("allowed %d, refused %d; want %d and %d", allowed.Load(), refused.Load(), p.Limit, 50-p.Limit)
	}
}

func TestPerIPMiddlewareSends429WithRetryAfter(t *testing.T) {
	l := newLimiter(t)
	fixedClock(l, time.Date(2026, 11, 28, 10, 0, 20, 0, time.UTC))
	p := Policy{Name: "middleware_" + crypto.RandomDigits(8), Limit: 2, Window: time.Minute}
	h := httpx.RequestID(httpx.RealIP(false)(l.PerIP(p)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))))

	hit := func(ip string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.RemoteAddr = ip + ":40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	hit("198.51.100.7")
	hit("198.51.100.7")
	rec := hit("198.51.100.7")

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third request = %d, want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != strconv.Itoa(40) {
		t.Fatalf("Retry-After = %q, want 40", got)
	}
	var body struct {
		Error     struct{ Code string } `json:"error"`
		RequestID string                `json:"request_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Code != "rate_limited" || body.RequestID == "" {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
	if rec := hit("198.51.100.8"); rec.Code != http.StatusNoContent {
		t.Fatalf("a different IP was limited: %d", rec.Code)
	}
}
