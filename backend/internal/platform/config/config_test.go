package config

import (
	"log/slog"
	"strings"
	"testing"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func valid() map[string]string {
	return map[string]string{
		"APP_ENV":              "development",
		"PORT":                 "8080",
		"LOG_LEVEL":            "info",
		"APP_DATABASE_URL":     "postgres://sb_app:secret@127.0.0.1:5432/securebank?sslmode=disable",
		"SMTP_HOST":            "localhost",
		"SMTP_PORT":            "1025",
		"MAIL_FROM":            "SecureBank <bank@example.test>",
		"OTP_HMAC_KEY":         testKey,
		"TOKEN_HMAC_KEY":       "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
		"DATA_ENCRYPTION_KEY":  "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
		"PIN_PEPPER":           "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
		"DEVICE_COOKIE_KEY":    "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=",
		"AUDIT_HMAC_KEY":       "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY=",
		"CRON_SECRET":          "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=",
		"PUBLIC_BASE_URL":      "http://localhost:3000",
		"TURNSTILE_SECRET_KEY": "1x0000000000000000000000000000000AA",
	}
}

// testKey is 32 bytes of 0x01, base64-encoded.
const testKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

// production returns a valid production environment.
func production() map[string]string {
	env := valid()
	env["APP_ENV"] = "production"
	env["APP_DATABASE_URL"] = "postgres://sb_app:secret@db.example:5432/securebank?sslmode=require"
	env["SMTP_HOST"] = "smtp.gmail.com"
	env["SMTP_PORT"] = "587"
	env["SMTP_USERNAME"] = "bank@example.test"
	env["SMTP_PASSWORD"] = "app-password"
	env["PUBLIC_BASE_URL"] = "https://securebank.vercel.app"
	env["TURNSTILE_SECRET_KEY"] = "0x4AAAAAAA-real-looking-secret"
	return env
}

func TestLoadValid(t *testing.T) {
	cfg, err := Load(envFrom(valid()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AppEnv != "development" || cfg.Port != 8080 || cfg.LogLevel != slog.LevelInfo ||
		cfg.DatabaseURL != "postgres://sb_app:secret@127.0.0.1:5432/securebank?sslmode=disable" ||
		cfg.SMTP != (SMTP{Host: "localhost", Port: 1025}) || cfg.MailFrom != "SecureBank <bank@example.test>" ||
		len(cfg.OTPKey) != 32 || cfg.OTPKey[0] != 1 || len(cfg.TokenKey) != 32 || cfg.TokenKey[0] != 2 ||
		len(cfg.DataKey) != 32 || cfg.DataKey[0] != 3 || len(cfg.PINPepper) != 32 || cfg.PINPepper[0] != 4 ||
		len(cfg.DeviceKey) != 32 || cfg.DeviceKey[0] != 5 || len(cfg.AuditKey) != 32 || cfg.AuditKey[0] != 6 ||
		cfg.PublicHost != "localhost" || cfg.TurnstileSecret != "1x0000000000000000000000000000000AA" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if _, err := Load(envFrom(production())); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
}

func TestLoadRejectsMissingOrMalformed(t *testing.T) {
	cases := map[string]struct{ key, value string }{
		"missing APP_ENV":     {"APP_ENV", ""},
		"unknown APP_ENV":     {"APP_ENV", "staging"},
		"APP_ENV wrong case":  {"APP_ENV", "Production"},
		"missing PORT":        {"PORT", ""},
		"non-numeric PORT":    {"PORT", "80a"},
		"PORT zero":           {"PORT", "0"},
		"PORT too large":      {"PORT", "65536"},
		"PORT with space":     {"PORT", " 8080"},
		"missing LOG_LEVEL":   {"LOG_LEVEL", ""},
		"unknown LOG_LEVEL":   {"LOG_LEVEL", "verbose"},
		"missing DB URL":      {"APP_DATABASE_URL", ""},
		"DB URL not a URL":    {"APP_DATABASE_URL", "host=localhost user=sb_app"},
		"DB URL wrong scheme": {"APP_DATABASE_URL", "mysql://u:p@localhost/db"},
		"missing SMTP_HOST":   {"SMTP_HOST", ""},
		"missing SMTP_PORT":   {"SMTP_PORT", ""},
		"bad SMTP_PORT":       {"SMTP_PORT", "smtp"},
		"user without pass":   {"SMTP_USERNAME", "bank@example.test"},
		"missing MAIL_FROM":   {"MAIL_FROM", ""},
		"bad MAIL_FROM":       {"MAIL_FROM", "not an address"},
		"missing OTP key":     {"OTP_HMAC_KEY", ""},
		"OTP key not base64":  {"OTP_HMAC_KEY", "not base64!"},
		"OTP key 16 bytes":    {"OTP_HMAC_KEY", "AQEBAQEBAQEBAQEBAQEBAQ=="},
		"OTP key 33 bytes":    {"OTP_HMAC_KEY", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"},
		"missing token key":   {"TOKEN_HMAC_KEY", ""},
		"token key 16 bytes":  {"TOKEN_HMAC_KEY", "AQEBAQEBAQEBAQEBAQEBAQ=="},
		"missing data key":    {"DATA_ENCRYPTION_KEY", ""},
		"data key 16 bytes":   {"DATA_ENCRYPTION_KEY", "AQEBAQEBAQEBAQEBAQEBAQ=="},
		"missing PIN pepper":  {"PIN_PEPPER", ""},
		"PIN pepper 16 bytes": {"PIN_PEPPER", "AQEBAQEBAQEBAQEBAQEBAQ=="},
		"missing device key":  {"DEVICE_COOKIE_KEY", ""},
		"missing audit key":   {"AUDIT_HMAC_KEY", ""},
		"missing cron secret": {"CRON_SECRET", ""},
		"short cron secret":   {"CRON_SECRET", "c2hvcnQ="},
		"missing base URL":    {"PUBLIC_BASE_URL", ""},
		"relative base URL":   {"PUBLIC_BASE_URL", "/app"},
		"base URL no scheme":  {"PUBLIC_BASE_URL", "securebank.vercel.app"},
		"base URL ftp":        {"PUBLIC_BASE_URL", "ftp://securebank.vercel.app"},
		"missing turnstile":   {"TURNSTILE_SECRET_KEY", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := valid()
			env[tc.key] = tc.value
			if _, err := Load(envFrom(env)); err == nil {
				t.Fatalf("expected an error for %s=%q", tc.key, tc.value)
			}
		})
	}
}

func TestLoadReportsAllProblems(t *testing.T) {
	_, err := Load(envFrom(map[string]string{}))
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, key := range []string{"APP_ENV", "PORT", "LOG_LEVEL", "APP_DATABASE_URL", "SMTP_HOST", "SMTP_PORT", "MAIL_FROM", "OTP_HMAC_KEY", "TOKEN_HMAC_KEY", "DATA_ENCRYPTION_KEY", "PIN_PEPPER", "DEVICE_COOKIE_KEY", "AUDIT_HMAC_KEY", "CRON_SECRET", "PUBLIC_BASE_URL", "TURNSTILE_SECRET_KEY"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error does not mention %s: %v", key, err)
		}
	}
}

func TestDatabaseURLRequiresTLSOutsideDevelopment(t *testing.T) {
	cases := []struct {
		env, sslmode string
		ok           bool
	}{
		{"development", "disable", true},
		{"preview", "require", true},
		{"production", "verify-full", true},
		{"production", "", false},
		{"production", "disable", false},
		{"production", "prefer", false}, // falls back to plain text
		{"preview", "allow", false},
	}
	for _, tc := range cases {
		t.Run(tc.env+"/"+tc.sslmode, func(t *testing.T) {
			env := production()
			env["APP_ENV"] = tc.env
			env["APP_DATABASE_URL"] = "postgres://sb_app:secret@db.example:5432/securebank?sslmode=" + tc.sslmode
			_, err := Load(envFrom(env))
			if tc.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestDatabaseURLNeverInErrors(t *testing.T) {
	env := valid()
	env["APP_ENV"] = "production"
	env["APP_DATABASE_URL"] = "postgres://sb_app:topsecretpw@db.example:5432/securebank"
	_, err := Load(envFrom(env))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "topsecretpw") || strings.Contains(err.Error(), "db.example") {
		t.Fatalf("error leaks the database URL: %v", err)
	}
}

func TestMailOutsideDevelopmentMustUseAuthenticatedSMTP(t *testing.T) {
	cases := map[string]map[string]string{
		"no credentials":       {"SMTP_USERNAME": "", "SMTP_PASSWORD": ""},
		"Mailpit on localhost": {"SMTP_HOST": "localhost", "SMTP_PORT": "1025"},
		"Mailpit by name":      {"SMTP_HOST": "mailpit"},
		"loopback address":     {"SMTP_HOST": "127.0.0.1"},
		"loopback, upper case": {"SMTP_HOST": "LOCALHOST"},
	}
	for name, overrides := range cases {
		for _, appEnv := range []string{"preview", "production"} {
			t.Run(appEnv+"/"+name, func(t *testing.T) {
				env := production()
				env["APP_ENV"] = appEnv
				for k, v := range overrides {
					env[k] = v
				}
				if _, err := Load(envFrom(env)); err == nil {
					t.Fatal("expected an error")
				}
			})
		}
	}
}

func TestSecretsNeverInErrors(t *testing.T) {
	env := production()
	env["SMTP_USERNAME"] = ""                         // makes the config invalid
	env["SMTP_PASSWORD"] = "gmail-app-password-value" // must not be echoed
	env["OTP_HMAC_KEY"] = "c2hvcnQta2V5LXZhbHVl"      // valid base64, wrong length
	_, err := Load(envFrom(env))
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, secret := range []string{"gmail-app-password-value", "c2hvcnQta2V5LXZhbHVl"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks a secret: %v", err)
		}
	}
}

func TestProductionRefusesTurnstileTestSecretsAndPlainHTTP(t *testing.T) {
	for _, secret := range []string{
		"1x0000000000000000000000000000000AA",
		"2x0000000000000000000000000000000AA",
		"3x0000000000000000000000000000000AA",
	} {
		env := production()
		env["TURNSTILE_SECRET_KEY"] = secret
		if _, err := Load(envFrom(env)); err == nil {
			t.Errorf("production accepted Cloudflare test secret %s", secret[:2])
		}
	}
	// Preview may use test secrets (no real users), but still needs https.
	env := production()
	env["APP_ENV"] = "preview"
	env["TURNSTILE_SECRET_KEY"] = "1x0000000000000000000000000000000AA"
	if _, err := Load(envFrom(env)); err != nil {
		t.Errorf("preview with a test secret rejected: %v", err)
	}
	env["PUBLIC_BASE_URL"] = "http://securebank.vercel.app"
	if _, err := Load(envFrom(env)); err == nil {
		t.Error("preview accepted an http PUBLIC_BASE_URL")
	}

	cfg, err := Load(envFrom(production()))
	if err != nil || cfg.PublicHost != "securebank.vercel.app" {
		t.Fatalf("PublicHost = %q, %v; want securebank.vercel.app", cfg.PublicHost, err)
	}
}
