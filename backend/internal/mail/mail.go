// Package mail sends the service's emails over SMTP: Gmail with STARTTLS in
// production, Mailpit locally. Every attempt is recorded in email_log
// (template and outcome only, never the body).
package mail

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	gomail "github.com/wneessen/go-mail"

	"securebank/internal/platform/config"
	"securebank/internal/store"
)

// Sender delivers templated emails.
type Sender struct {
	client *gomail.Client
	from   string
	pool   *pgxpool.Pool // email_log is written outside any caller transaction, so failures are kept
}

// NewSender builds an SMTP client. With credentials (required by config
// outside development) STARTTLS is mandatory; without them it talks plain SMTP
// to Mailpit.
func NewSender(smtp config.SMTP, from string, pool *pgxpool.Pool) (*Sender, error) {
	opts := []gomail.Option{gomail.WithPort(smtp.Port), gomail.WithTimeout(5 * time.Second)}
	if smtp.Username != "" {
		opts = append(opts,
			gomail.WithTLSPolicy(gomail.TLSMandatory),
			gomail.WithSMTPAuth(gomail.SMTPAuthPlain),
			gomail.WithUsername(smtp.Username),
			gomail.WithPassword(smtp.Password))
	} else {
		opts = append(opts, gomail.WithTLSPolicy(gomail.NoTLS))
	}
	client, err := gomail.NewClient(smtp.Host, opts...)
	if err != nil {
		return nil, err
	}
	return &Sender{client: client, from: from, pool: pool}, nil
}

// Send renders template t with data and delivers it to one recipient, inside
// the request (no queue). userID may be empty for emails not tied to a user.
func (s *Sender) Send(ctx context.Context, userID uuid.NullUUID, t Template, to string, data map[string]string) error {
	subject, body, err := render(t, data)
	if err != nil {
		return err
	}
	msg := gomail.NewMsg()
	if err := msg.From(s.from); err != nil {
		return err
	}
	if err := msg.To(to); err != nil {
		return err
	}
	msg.Subject(subject)
	msg.SetBodyString(gomail.TypeTextHTML, body)

	sendErr := s.client.DialAndSendWithContext(ctx, msg)
	s.record(ctx, userID, t, sendErr)
	return sendErr
}

func (s *Sender) record(ctx context.Context, userID uuid.NullUUID, t Template, sendErr error) {
	entry := store.InsertEmailLogParams{UserID: userID, Template: string(t), Status: "sent"}
	if sendErr != nil {
		msg := sendErr.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		entry.Status = "failed"
		entry.Error = pgtype.Text{String: msg, Valid: true}
	}
	// A logging failure must not turn a delivered email into an error.
	if err := store.New(s.pool).InsertEmailLog(context.WithoutCancel(ctx), entry); err != nil {
		slog.ErrorContext(ctx, "record email delivery", "error", err.Error(), "template", string(t))
	}
}
