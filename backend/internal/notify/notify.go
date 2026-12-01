// Package notify keeps the in-app notifications. Every alert email is
// also written as a notification by Sender, so each event that is emailed is
// in the notification list too. Emails that carry a code never are.
package notify

import (
	"bytes"
	"context"
	"log/slog"
	"text/template"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/mail"
	"securebank/internal/store"
)

// Mailer sends one templated email (mail.Sender, or a test double).
type Mailer interface {
	Send(ctx context.Context, userID uuid.NullUUID, t mail.Template, to string, data map[string]string) error
}

// Sender sends each email through Next and, for the alert templates below,
// first records the same news as a notification for userID. It is called
// after the change has committed, like every email (it takes its own connection).
type Sender struct {
	Next Mailer
	Pool *pgxpool.Pool
}

type text struct {
	title string
	body  *template.Template
}

func note(title, body string) text {
	// Plain text (the frontend renders it as text), and a missing field fails loudly.
	return text{title, template.Must(template.New("").Option("missingkey=error").Parse(body))}
}

// texts are the notifications, one per alert email. Codes (verify, OTPs,
// reset) and the registration notice are not notifications.
var texts = map[mail.Template]text{
	mail.DebitAlert:       note("Money sent", "₹{{.Amount}} was sent from account {{.Account}} (reference {{.Reference}}). Balance: ₹{{.Balance}}."),
	mail.CreditAlert:      note("Money received", "₹{{.Amount}} was received in account {{.Account}} (reference {{.Reference}}). Balance: ₹{{.Balance}}."),
	mail.TransferHeld:     note("Transfer held for review", "Your transfer of ₹{{.Amount}} (reference {{.Reference}}) is being reviewed by our team. No money has left your account."),
	mail.TransferRejected: note("Transfer not sent", "Your transfer of ₹{{.Amount}} (reference {{.Reference}}) was not sent after a security review. No money left your account."),
	mail.TransferFailed:   note("Transfer could not be sent", "Your transfer of ₹{{.Amount}} (reference {{.Reference}}) was approved after review but could not be sent. No money left your account."),
	mail.NewDeviceLogin:   note("New sign-in", "Signed in from a new device: {{.Device}}, IP address {{.IP}}, at {{.Time}}."),
	mail.AccountLocked:    note("Sign-in locked", "After several wrong passwords, sign-in to your account is locked until {{.Until}}."),
	mail.SecurityAlert:    note("Security setting changed", "{{.Change}} on {{.Time}}."),
	mail.EmailChanged:     note("Email address changed", "The email address on your account was changed."),
	mail.KYCApproved:      note("Account opened", "Your savings account {{.Account}} is open, with a welcome credit of ₹10,000.00."),
	mail.KYCRejected:      note("Identity document not approved", "We couldn't approve your identity document: {{.Reason}} Upload a new one to continue."),
}

// Send implements Mailer. A notification that can't be written is logged and
// never stops the email (nor undoes the change).
func (s Sender) Send(ctx context.Context, userID uuid.NullUUID, t mail.Template, to string, data map[string]string) error {
	if n, ok := texts[t]; ok && userID.Valid {
		if err := s.add(ctx, userID.UUID, t, n, data); err != nil {
			slog.ErrorContext(ctx, "write notification", "template", string(t), "error", err.Error())
		}
	}
	return s.Next.Send(ctx, userID, t, to, data)
}

func (s Sender) add(ctx context.Context, userID uuid.UUID, t mail.Template, n text, data map[string]string) error {
	var body bytes.Buffer
	if err := n.body.Execute(&body, data); err != nil {
		return err
	}
	return store.New(s.Pool).InsertNotification(ctx, store.InsertNotificationParams{UserID: userID, Kind: string(t), Title: n.title, Body: body.String()})
}
