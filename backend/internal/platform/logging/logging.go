// Package logging builds the service's JSON logger. It redacts secret-looking
// fields and adds the request ID to every line logged with a request context.
//
// Redaction works on attribute keys, so log values as separate fields
// (slog.String("email_masked", ...)), never whole request structs or bodies.
package logging

import (
	"context"
	"io"
	"log/slog"
	"strings"
)

// Redacted replaces the value of any sensitive attribute.
const Redacted = "[REDACTED]"

// Any key containing one of these is redacted (case-insensitive). Broad on
// purpose: over-redacting a harmless key is cheaper than leaking a secret.
var sensitive = []string{
	"password", "passwd", "secret", "token", "otp", "pin", "recovery",
	"cookie", "authorization", "captcha", "account_number", "manual_key",
}

// New returns a JSON logger writing to w at the given level.
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: redact})
	return slog.New(requestIDHandler{h})
}

func redact(_ []string, a slog.Attr) slog.Attr {
	key := strings.ToLower(a.Key)
	if key == "code" { // the TOTP code field in requests; log API error codes as "error_code"
		return slog.String(a.Key, Redacted)
	}
	for _, s := range sensitive {
		if strings.Contains(key, s) {
			return slog.String(a.Key, Redacted)
		}
	}
	return a
}

type ctxKey struct{}

// WithRequestID stores the request ID for logging.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// RequestID returns the request ID stored in ctx, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// requestIDHandler adds request_id to records logged with a request context.
type requestIDHandler struct{ slog.Handler }

func (h requestIDHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := RequestID(ctx); id != "" {
		r.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h requestIDHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return requestIDHandler{h.Handler.WithAttrs(attrs)}
}

func (h requestIDHandler) WithGroup(name string) slog.Handler {
	return requestIDHandler{h.Handler.WithGroup(name)}
}
