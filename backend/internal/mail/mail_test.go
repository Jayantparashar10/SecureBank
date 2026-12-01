package mail

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/config"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/testdb"
)

// required lists each template's fields; rendering with exactly these must work.
var required = map[Template][]string{
	VerifyEmail:    {"Name", "Code", "CustomerID"},
	NewDeviceLogin: {"Name", "Device", "IP", "Time"},
	TransferOTP:    {"Name", "Code", "Amount", "Payee", "Reference"},
	PayeeOTP:       {"Name", "Code", "Payee"},
	PasswordReset:  {"Name", "Code"},
	SettingsOTP:    {"Name", "Code", "Action"},
	DebitAlert:     {"Name", "Amount", "Account", "Reference", "Balance"},
	CreditAlert:    {"Name", "Amount", "Account", "Reference", "Balance"},
	AccountLocked:  {"Name", "Until"},
	EmailChanged:   {"Name", "NewEmail"},

	RegistrationAttempt: {"Name"},
	SecurityAlert:       {"Name", "Change", "Time"},
	KYCApproved:         {"Name", "Account"},
	KYCRejected:         {"Name", "Reason"},
	TransferHeld:        {"Name", "Amount", "Reference"},
	TransferRejected:    {"Name", "Amount", "Reference"},
	TransferFailed:      {"Name", "Amount", "Reference"},
}

func dataFor(t Template) map[string]string {
	d := map[string]string{}
	for _, k := range required[t] {
		d[k] = "value-of-" + k
	}
	return d
}

func TestEveryTemplateRenders(t *testing.T) {
	if len(required) != len(templates) {
		t.Fatalf("test lists %d templates, package has %d", len(required), len(templates))
	}
	for name := range templates {
		subject, body, err := render(name, dataFor(name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if subject == "" || !strings.Contains(body, "value-of-Name") {
			t.Errorf("%s: subject %q, body missing data", name, subject)
		}
	}
}

func TestMissingFieldIsAnError(t *testing.T) {
	d := dataFor(TransferOTP)
	delete(d, "Amount")
	if _, _, err := render(TransferOTP, d); err == nil {
		t.Fatal("rendering without Amount should fail, not print <no value>")
	}
	if _, _, err := render("nope", nil); err == nil {
		t.Fatal("unknown template should fail")
	}
}

func TestValuesAreHTMLEscaped(t *testing.T) {
	d := dataFor(PayeeOTP)
	d["Name"] = `<img src=x onerror=alert(1)>`
	d["Payee"] = `<script>alert(1)</script>`
	_, body, err := render(PayeeOTP, d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<img") {
		t.Fatalf("markup was not escaped: %s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("expected escaped text: %s", body)
	}
}

// ---- Delivery (Mailpit + Postgres) ----

func mailpitURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv("TEST_MAILPIT_URL")
	if u == "" {
		t.Skip("TEST_MAILPIT_URL not set; start docker compose and set it (http://127.0.0.1:8025) to test delivery")
	}
	return u
}

func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(context.Background(), testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func emailLog(t *testing.T, pool *pgxpool.Pool, user uuid.UUID) (status, errText string) {
	t.Helper()
	var e *string
	err := pool.QueryRow(context.Background(),
		"SELECT status, error FROM email_log WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1", user).Scan(&status, &e)
	if err != nil {
		t.Fatal(err)
	}
	if e != nil {
		errText = *e
	}
	return status, errText
}

func newUser(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	digits := strings.TrimPrefix(testdb.CustomerID(t, pool), "SB")
	var id uuid.UUID
	err := pool.QueryRow(context.Background(), `INSERT INTO users (customer_id, role, full_name, email, mobile, password_hash)
		VALUES ($1, 'customer', 'Mail Tester', $2, '9000000000', 'x') RETURNING id`, "SB"+digits, "mail."+digits+"@example.test").Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSendDeliversThroughMailpit(t *testing.T) {
	api := mailpitURL(t)
	pool := testPool(t)
	user := newUser(t, pool)
	to := "recipient." + crypto.RandomDigits(10) + "@example.test"

	s, err := NewSender(config.SMTP{Host: "127.0.0.1", Port: 1025}, "SecureBank <bank@example.test>", pool)
	if err != nil {
		t.Fatal(err)
	}
	d := dataFor(VerifyEmail)
	d["Code"] = "482915"
	if err := s.Send(context.Background(), uuid.NullUUID{UUID: user, Valid: true}, VerifyEmail, to, d); err != nil {
		t.Fatalf("send: %v", err)
	}

	msg := fetchFromMailpit(t, api, to)
	if msg.Subject != "Your SecureBank verification code" || !strings.Contains(msg.HTML, "<strong>482915</strong>") {
		t.Fatalf("unexpected message: subject %q, html %q", msg.Subject, msg.HTML)
	}
	if status, _ := emailLog(t, pool, user); status != "sent" {
		t.Fatalf("email_log status = %q, want sent", status)
	}
	var leaked int
	_ = pool.QueryRow(context.Background(), "SELECT count(*) FROM email_log WHERE error LIKE '%482915%' OR template LIKE '%482915%'").Scan(&leaked)
	if leaked != 0 {
		t.Fatal("the code was written to email_log")
	}
}

func TestFailedSendIsLogged(t *testing.T) {
	pool := testPool(t)
	user := newUser(t, pool)
	// Nothing listens on port 1: delivery fails fast.
	s, err := NewSender(config.SMTP{Host: "127.0.0.1", Port: 1}, "SecureBank <bank@example.test>", pool)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), uuid.NullUUID{UUID: user, Valid: true}, PasswordReset, "x@example.test", dataFor(PasswordReset))
	if err == nil {
		t.Fatal("send to a closed port should fail")
	}
	if status, errText := emailLog(t, pool, user); status != "failed" || errText == "" {
		t.Fatalf("email_log = %q / %q, want failed with an error", status, errText)
	}
}

type mailpitMessage struct {
	Subject string
	HTML    string
}

// fetchFromMailpit polls Mailpit's REST API for the newest message to addr.
func fetchFromMailpit(t *testing.T, api, addr string) mailpitMessage {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var list struct {
			Messages []struct{ ID string } `json:"messages"`
		}
		getJSON(t, fmt.Sprintf("%s/api/v1/search?query=%s", api, url.QueryEscape("to:"+addr)), &list)
		if len(list.Messages) > 0 {
			var m mailpitMessage
			getJSON(t, api+"/api/v1/message/"+list.Messages[0].ID, &m)
			return m
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no message to %s arrived in Mailpit", addr)
	return mailpitMessage{}
}

func getJSON(t *testing.T, u string, v any) {
	t.Helper()
	resp, err := http.Get(u) //nolint:gosec // test-only call to the local Mailpit API
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}
