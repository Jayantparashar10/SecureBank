package notify

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"securebank/internal/mail"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/store"
	"securebank/internal/testdb"
)

// Emails that carry a code (or go to someone who may not be the account
// holder) must never be copied into the notification list.
func TestCodesAreNeverNotifications(t *testing.T) {
	for _, tm := range []mail.Template{mail.VerifyEmail, mail.TransferOTP, mail.PayeeOTP, mail.PasswordReset, mail.SettingsOTP, mail.RegistrationAttempt} {
		if _, ok := texts[tm]; ok {
			t.Errorf("%s is a notification", tm)
		}
	}
}

func TestEveryNotificationRenders(t *testing.T) {
	data := map[string]string{}
	for _, k := range []string{"Name", "Amount", "Account", "Reference", "Balance", "Device", "IP", "Time", "Until", "Change", "Reason", "NewEmail"} {
		data[k] = "value-of-" + k
	}
	for tm, n := range texts {
		var b strings.Builder
		if err := n.body.Execute(&b, data); err != nil || n.title == "" || strings.Contains(b.String(), "no value") {
			t.Errorf("%s: %q %v", tm, b.String(), err)
		}
	}
}

type fakeMailer struct {
	sent int
	err  error
}

func (f *fakeMailer) Send(context.Context, uuid.NullUUID, mail.Template, string, map[string]string) error {
	f.sent++
	return f.err
}

func TestSenderWritesAlertsOnly(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.AppURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	u, err := store.New(pool).CreateUser(ctx, store.CreateUserParams{CustomerID: testdb.CustomerID(t, pool), Role: "customer",
		FullName: "Asha Verma", Email: "notify." + crypto.RandomDigits(10) + "@example.test", Mobile: "9876543210", PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	next := &fakeMailer{err: errors.New("smtp down")}
	s := Sender{Next: next, Pool: pool}
	user := uuid.NullUUID{UUID: u.ID, Valid: true}
	alert := map[string]string{"Name": "Asha", "Amount": "5.00", "Account": "XXXXXXXX1234", "Reference": "TXNAAAAAAAAAA", "Balance": "9995.00"}
	if err := s.Send(ctx, user, mail.DebitAlert, u.Email, alert); err == nil || next.sent != 1 {
		t.Fatalf("email error not returned (%v) or email not sent (%d)", err, next.sent)
	}
	_ = s.Send(ctx, user, mail.TransferOTP, u.Email, map[string]string{"Name": "Asha", "Code": "123456", "Amount": "5.00", "Payee": "K* Rao", "Reference": "TXNAAAAAAAAAA"})
	_ = s.Send(ctx, uuid.NullUUID{}, mail.DebitAlert, u.Email, alert) // no user: nowhere to put it
	var kinds []string
	rows, _ := pool.Query(ctx, "SELECT kind || ': ' || title || ' / ' || body FROM notifications WHERE user_id = $1", u.ID)
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		kinds = append(kinds, k)
	}
	if len(kinds) != 1 || kinds[0] != "debit_alert: Money sent / ₹5.00 was sent from account XXXXXXXX1234 (reference TXNAAAAAAAAAA). Balance: ₹9995.00." {
		t.Fatalf("notifications %q", kinds)
	}
	if next.sent != 3 {
		t.Fatalf("%d emails sent, want 3 (a notification never replaces the email)", next.sent)
	}
}
