package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, slog.LevelDebug)

	secrets := map[string]string{
		"password":         "hunter2-password",
		"new_password":     "hunter3-password",
		"pin":              "482915",
		"otp":              "123456",
		"totp_code":        "654321",
		"code":             "111222",
		"recovery_code":    "abcde-fghij",
		"csrf_token":       "csrf-value",
		"Authorization":    "Bearer cron-secret",
		"account_number":   "123456789012",
		"captcha_token":    "XXXX.DUMMY.TOKEN.XXXX",
		"TOTP_SECRET":      "JBSWY3DPEHPK3PXP",
		"session_cookie":   "cookie-value",
		"manual_key":       "JBSWY3DPEHPK3PXQ",
		"lookup_token_raw": "lookup-value",
	}
	args := []any{"user_id", "7f0c1d2e", "route", "/api/auth/login", "error_code", "validation_failed"}
	for k, v := range secrets {
		args = append(args, k, v)
	}
	args = append(args, slog.Group("body", "otp", "999888", "nickname", "Mum"))
	log.Info("test", args...)

	out := buf.String()
	for k, v := range secrets {
		if strings.Contains(out, v) {
			t.Errorf("%s leaked: %s", k, out)
		}
	}
	if strings.Contains(out, "999888") {
		t.Errorf("otp inside a group leaked: %s", out)
	}
	for _, keep := range []string{"7f0c1d2e", "/api/auth/login", "validation_failed", "Mum"} {
		if !strings.Contains(out, keep) {
			t.Errorf("harmless value %q was dropped: %s", keep, out)
		}
	}
}

func TestAddsRequestID(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, slog.LevelInfo)

	log.InfoContext(WithRequestID(context.Background(), "req-123"), "with id")
	log.InfoContext(context.Background(), "without id")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2", len(lines))
	}
	var first, second map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &first)
	_ = json.Unmarshal([]byte(lines[1]), &second)
	if first["request_id"] != "req-123" {
		t.Errorf("request_id = %v, want req-123", first["request_id"])
	}
	if _, ok := second["request_id"]; ok {
		t.Errorf("request_id should be absent without a request context")
	}
}
