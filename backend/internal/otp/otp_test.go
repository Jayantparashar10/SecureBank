package otp

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/mail"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/testdb"
)

// fakeMailer records what would have been emailed, so tests can read the code.
type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
	fail error
}

type sentMail struct {
	template mail.Template
	to       string
	data     map[string]string
}

func (f *fakeMailer) Send(_ context.Context, _ uuid.NullUUID, t mail.Template, to string, data map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.sent = append(f.sent, sentMail{t, to, data})
	return nil
}

func (f *fakeMailer) lastCode(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatal("no email sent")
	}
	return f.sent[len(f.sent)-1].data["Code"]
}

type env struct {
	svc    *Service
	pool   *pgxpool.Pool
	mailer *fakeMailer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	m := &fakeMailer{}
	return &env{svc: New(bytes.Repeat([]byte{9}, 32), pool, m), pool: pool, mailer: m}
}

func (e *env) newUser(t *testing.T) Recipient {
	t.Helper()
	digits := strings.TrimPrefix(testdb.CustomerID(t, e.pool), "SB")
	email := "otp." + digits + "@example.test"
	var id uuid.UUID
	err := e.pool.QueryRow(context.Background(), `INSERT INTO users (customer_id, role, full_name, email, mobile, password_hash)
		VALUES ($1, 'customer', 'Otp Tester', $2, '9000000000', 'x') RETURNING id`, "SB"+digits, email).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return Recipient{UserID: id, Email: email, Name: "Otp Tester"}
}

func (e *env) issue(t *testing.T, to Recipient, p Purpose, bindTo string) (Challenge, string) {
	t.Helper()
	ch, err := e.svc.Issue(context.Background(), to, p, bindTo, map[string]string{
		"CustomerID": "SB00000000", "Amount": "10.00", "Payee": "R**** S", "Reference": "TXNABCDEFGHIJ",
	})
	if err != nil {
		t.Fatalf("issue %s: %v", p, err)
	}
	return ch, e.mailer.lastCode(t)
}

func (e *env) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func wrong(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func TestIssueEmailsTheCodeAndStoresOnlyItsHash(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	ch, code := e.issue(t, u, Transfer, "transfer-1")

	if len(code) != 6 {
		t.Fatalf("code %q is not 6 digits", code)
	}
	sent := e.mailer.sent[len(e.mailer.sent)-1]
	if sent.template != mail.TransferOTP || sent.to != u.Email || sent.data["Amount"] != "10.00" {
		t.Fatalf("unexpected email: %+v", sent)
	}
	if d := time.Until(ch.ExpiresAt); d < 4*time.Minute || d > 5*time.Minute+5*time.Second {
		t.Fatalf("expires in %v, want 5 minutes", d)
	}

	var stored []byte
	if err := e.pool.QueryRow(context.Background(), "SELECT code_hash FROM otp_challenges WHERE id = $1", ch.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte(code)) || !bytes.Equal(stored, e.svc.codeHash(ch.ID, code)) {
		t.Fatal("stored value is not the HMAC of the code")
	}
}

func TestSettingsCodesSayWhatTheyAreFor(t *testing.T) {
	e := newEnv(t)
	e.issue(t, e.newUser(t), ChangePIN, "")
	if got := e.mailer.sent[len(e.mailer.sent)-1].data["Action"]; got != "change your Transaction PIN" {
		t.Fatalf("Action = %q", got)
	}
	if _, err := e.svc.Issue(context.Background(), e.newUser(t), "launch_missiles", "", nil); err == nil {
		t.Fatal("unknown purpose accepted")
	}
}

func TestUsedCodeFails(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	ch, code := e.issue(t, u, AddPayee, "payee-1")

	if err := e.svc.Verify(context.Background(), ch.ID, u.UserID, AddPayee, "payee-1", code); err != nil {
		t.Fatalf("right code refused: %v", err)
	}
	if err := e.svc.Verify(context.Background(), ch.ID, u.UserID, AddPayee, "payee-1", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reused code: got %v, want ErrInvalid", err)
	}
}

func TestFourthGuessIsRefused(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	ch, code := e.issue(t, u, Transfer, "transfer-1")
	ctx := context.Background()

	want := []error{ErrInvalid, ErrInvalid, ErrLocked}
	for i, w := range want {
		if err := e.svc.Verify(ctx, ch.ID, u.UserID, Transfer, "transfer-1", wrong(code)); !errors.Is(err, w) {
			t.Fatalf("wrong guess %d: got %v, want %v", i+1, err, w)
		}
	}
	if err := e.svc.Verify(ctx, ch.ID, u.UserID, Transfer, "transfer-1", code); !errors.Is(err, ErrLocked) {
		t.Fatalf("4th guess (the right code): got %v, want ErrLocked", err)
	}
}

func TestCodeOnlyWorksForItsOwnTransferUserAndPurpose(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	ch, code := e.issue(t, u, Transfer, "transfer-A|acct-1|acct-2|500000")
	ctx := context.Background()

	if err := e.svc.Verify(ctx, ch.ID, u.UserID, Transfer, "transfer-B|acct-1|acct-2|500000", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("transfer A's code on transfer B: got %v, want ErrInvalid", err)
	}
	if err := e.svc.Verify(ctx, ch.ID, u.UserID, Transfer, "transfer-A|acct-1|acct-3|500000", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("code with a changed destination: got %v, want ErrInvalid", err)
	}
	if err := e.svc.Verify(ctx, ch.ID, e.newUser(t).UserID, Transfer, "transfer-A|acct-1|acct-2|500000", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("another user's challenge: got %v, want ErrInvalid", err)
	}
	if err := e.svc.Verify(ctx, ch.ID, u.UserID, AddPayee, "transfer-A|acct-1|acct-2|500000", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong purpose: got %v, want ErrInvalid", err)
	}
	if err := e.svc.Verify(ctx, uuid.New(), u.UserID, Transfer, "transfer-A|acct-1|acct-2|500000", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown challenge: got %v, want ErrInvalid", err)
	}
}

func TestExpiredCodeFails(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	ch, code := e.issue(t, u, ResetPassword, "")
	e.exec(t, "UPDATE otp_challenges SET expires_at = now() - interval '1 second' WHERE id = $1", ch.ID)

	if err := e.svc.Verify(context.Background(), ch.ID, u.UserID, ResetPassword, "", code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired code: got %v, want ErrInvalid", err)
	}
}

func TestConcurrentVerifiesLetExactlyOneSucceed(t *testing.T) {
	e := newEnv(t)
	for round := range 10 {
		u := e.newUser(t)
		ch, code := e.issue(t, u, Transfer, "transfer-1")

		var wg sync.WaitGroup
		results := make([]error, 2)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i] = e.svc.Verify(context.Background(), ch.ID, u.UserID, Transfer, "transfer-1", code)
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range results {
			if err == nil {
				ok++
			} else if !errors.Is(err, ErrInvalid) {
				t.Fatalf("round %d: unexpected error %v", round, err)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d verifies succeeded, want exactly 1", round, ok)
		}
	}
}

// A handler that verifies inside a transaction which then rolls back must not
// get its wrong guesses back.
func TestRolledBackRequestsStillCountGuesses(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	ch, code := e.issue(t, u, ChangePassword, "")
	ctx := context.Background()

	for range 3 {
		tx, err := e.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = e.svc.Verify(ctx, ch.ID, u.UserID, ChangePassword, "", wrong(code))
		_ = tx.Rollback(ctx)
	}
	if err := e.svc.Verify(ctx, ch.ID, u.UserID, ChangePassword, "", code); !errors.Is(err, ErrLocked) {
		t.Fatalf("after 3 rolled-back wrong guesses: got %v, want ErrLocked", err)
	}
}

func TestResendNeeds60SecondsAndReplacesTheOldCode(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	first, firstCode := e.issue(t, u, VerifyEmail, "")

	_, err := e.svc.Issue(context.Background(), u, VerifyEmail, "", map[string]string{"CustomerID": "SB00000000"})
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != "rate_limited" || he.RetryAfter <= 0 || he.RetryAfter > time.Minute {
		t.Fatalf("immediate resend: got %v, want 429 with Retry-After up to 60 s", err)
	}

	// Another purpose isn't held back by this one.
	e.issue(t, u, ChangePIN, "")

	e.exec(t, "UPDATE otp_challenges SET created_at = created_at - interval '61 seconds' WHERE user_id = $1", u.UserID)
	second, secondCode := e.issue(t, u, VerifyEmail, "")

	if err := e.svc.Verify(context.Background(), first.ID, u.UserID, VerifyEmail, "", firstCode); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old code after a resend: got %v, want ErrInvalid", err)
	}
	if err := e.svc.Verify(context.Background(), second.ID, u.UserID, VerifyEmail, "", secondCode); err != nil {
		t.Fatalf("new code: %v", err)
	}
}

func TestAtMostFiveCodesPerHour(t *testing.T) {
	e := newEnv(t)
	u := e.newUser(t)
	// Different purposes, so the 60 s spacing doesn't apply.
	for _, p := range []Purpose{ChangePassword, ChangePIN, PINReset, ChangeEmailOld, ChangeEmailNew} {
		e.issue(t, u, p, "")
	}
	_, err := e.svc.Issue(context.Background(), u, AddPayee, "", map[string]string{"Payee": "x"})
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != "rate_limited" || he.RetryAfter < 59*time.Minute || he.RetryAfter > time.Hour {
		t.Fatalf("6th code in an hour: got %v, want 429 with about an hour to wait", err)
	}

	// The window rolls: once the oldest code is over an hour old, one more is allowed.
	e.exec(t, `UPDATE otp_challenges SET created_at = now() - interval '61 minutes'
		WHERE id = (SELECT id FROM otp_challenges WHERE user_id = $1 ORDER BY created_at LIMIT 1)`, u.UserID)
	e.issue(t, u, AddPayee, "")
}

func TestFailedDeliveryIsAnError(t *testing.T) {
	e := newEnv(t)
	e.mailer.fail = errors.New("smtp: connection refused")
	if _, err := e.svc.Issue(context.Background(), e.newUser(t), ResetPassword, "", nil); err == nil {
		t.Fatal("Issue should fail when the email can't be sent")
	}
}
