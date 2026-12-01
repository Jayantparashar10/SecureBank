// Package config loads and validates the service's environment variables.
// The service refuses to start if any value is missing or malformed.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"strconv"
	"strings"

	"securebank/internal/captcha"
)

// Config holds every setting the service reads from the environment.
type Config struct {
	AppEnv      string // development, preview or production
	Port        int
	LogLevel    slog.Level
	DatabaseURL string // APP_DATABASE_URL: runtime role sb_app; never log it
	SMTP        SMTP
	MailFrom    string // MAIL_FROM, e.g. "SecureBank <bank@example.com>"
	OTPKey      []byte // OTP_HMAC_KEY: 32 bytes; hashes OTP codes at rest
	TokenKey    []byte // TOKEN_HMAC_KEY: 32 bytes; hashes recovery codes and tokens
	DataKey     []byte // DATA_ENCRYPTION_KEY: 32 bytes; AES-256-GCM for TOTP secrets and KYC files
	PINPepper   []byte // PIN_PEPPER: 32 bytes; HMAC applied to PINs before Argon2id
	DeviceKey   []byte // DEVICE_COOKIE_KEY: 32 bytes; hashes remembered-device cookies
	AuditKey    []byte // AUDIT_HMAC_KEY: 32 bytes; keys the audit-log hash chain
	CronSecret  string // CRON_SECRET: the bearer Vercel's cron sends (32 bytes, base64, used as is); never log it

	PublicBaseURL   string // PUBLIC_BASE_URL: the site's origin; https outside development
	PublicHost      string // its hostname: the only one a Turnstile token is accepted for
	TurnstileSecret string // TURNSTILE_SECRET_KEY; never log it
}

// SMTP is the outgoing mail server: Gmail (STARTTLS, app password) outside
// development, Mailpit (no TLS, no auth) locally.
type SMTP struct {
	Host     string
	Port     int
	Username string
	Password string // never log it
}

// Load reads the configuration through getenv (os.Getenv in production)
// and returns every problem it finds at once.
func Load(getenv func(string) string) (Config, error) {
	var cfg Config
	var errs []error

	switch env := getenv("APP_ENV"); env {
	case "development", "preview", "production":
		cfg.AppEnv = env
	case "":
		errs = append(errs, errors.New("APP_ENV is required"))
	default:
		errs = append(errs, fmt.Errorf("APP_ENV must be development, preview or production, got %q", env))
	}

	if p := getenv("PORT"); p == "" {
		errs = append(errs, errors.New("PORT is required"))
	} else if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		errs = append(errs, fmt.Errorf("PORT must be a number from 1 to 65535, got %q", p))
	} else {
		cfg.Port = n
	}

	switch lvl := getenv("LOG_LEVEL"); lvl {
	case "debug":
		cfg.LogLevel = slog.LevelDebug
	case "info":
		cfg.LogLevel = slog.LevelInfo
	case "warn":
		cfg.LogLevel = slog.LevelWarn
	case "error":
		cfg.LogLevel = slog.LevelError
	case "":
		errs = append(errs, errors.New("LOG_LEVEL is required"))
	default:
		errs = append(errs, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error, got %q", lvl))
	}

	// The URL holds a password, so error messages never include it.
	if dbURL := getenv("APP_DATABASE_URL"); dbURL == "" {
		errs = append(errs, errors.New("APP_DATABASE_URL is required"))
	} else if u, err := url.Parse(dbURL); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		errs = append(errs, errors.New("APP_DATABASE_URL must be a postgres:// URL"))
	} else if cfg.AppEnv != "development" && !requiresTLS(u.Query().Get("sslmode")) {
		errs = append(errs, errors.New("APP_DATABASE_URL must set sslmode=require, verify-ca or verify-full outside development"))
	} else {
		cfg.DatabaseURL = dbURL
	}

	cfg.SMTP.Host = getenv("SMTP_HOST")
	cfg.SMTP.Username = getenv("SMTP_USERNAME")
	cfg.SMTP.Password = getenv("SMTP_PASSWORD")
	if cfg.SMTP.Host == "" {
		errs = append(errs, errors.New("SMTP_HOST is required"))
	}
	if p := getenv("SMTP_PORT"); p == "" {
		errs = append(errs, errors.New("SMTP_PORT is required"))
	} else if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		errs = append(errs, fmt.Errorf("SMTP_PORT must be a number from 1 to 65535, got %q", p))
	} else {
		cfg.SMTP.Port = n
	}
	if (cfg.SMTP.Username == "") != (cfg.SMTP.Password == "") {
		errs = append(errs, errors.New("SMTP_USERNAME and SMTP_PASSWORD must be set together"))
	}
	// Outside development, mail must go through an authenticated server, which
	// forces STARTTLS, never through Mailpit or another local relay.
	if cfg.AppEnv != "" && cfg.AppEnv != "development" {
		if cfg.SMTP.Username == "" {
			errs = append(errs, errors.New("SMTP_USERNAME and SMTP_PASSWORD are required outside development (STARTTLS is mandatory)"))
		}
		if isLocalHost(cfg.SMTP.Host) {
			errs = append(errs, errors.New("SMTP_HOST must not be a local server (Mailpit) outside development"))
		}
	}

	if from := getenv("MAIL_FROM"); from == "" {
		errs = append(errs, errors.New("MAIL_FROM is required"))
	} else if _, err := mail.ParseAddress(from); err != nil {
		errs = append(errs, errors.New(`MAIL_FROM must be an address like "SecureBank <bank@example.com>"`))
	} else {
		cfg.MailFrom = from
	}

	for _, k := range []struct {
		name string
		dst  *[]byte
	}{{"OTP_HMAC_KEY", &cfg.OTPKey}, {"TOKEN_HMAC_KEY", &cfg.TokenKey}, {"DATA_ENCRYPTION_KEY", &cfg.DataKey}, {"PIN_PEPPER", &cfg.PINPepper}, {"DEVICE_COOKIE_KEY", &cfg.DeviceKey}, {"AUDIT_HMAC_KEY", &cfg.AuditKey}} {
		if key, err := decodeKey(k.name, getenv(k.name)); err != nil {
			errs = append(errs, err)
		} else {
			*k.dst = key
		}
	}

	if _, err := decodeKey("CRON_SECRET", getenv("CRON_SECRET")); err != nil {
		errs = append(errs, err)
	} else {
		cfg.CronSecret = getenv("CRON_SECRET")
	}

	if raw := getenv("PUBLIC_BASE_URL"); raw == "" {
		errs = append(errs, errors.New("PUBLIC_BASE_URL is required"))
	} else if u, err := url.Parse(raw); err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		errs = append(errs, fmt.Errorf("PUBLIC_BASE_URL must be an absolute URL like https://securebank.vercel.app, got %q", raw))
	} else if u.Scheme != "https" && cfg.AppEnv != "development" {
		errs = append(errs, errors.New("PUBLIC_BASE_URL must use https outside development"))
	} else {
		cfg.PublicBaseURL, cfg.PublicHost = raw, u.Hostname()
	}

	cfg.TurnstileSecret = getenv("TURNSTILE_SECRET_KEY")
	if cfg.TurnstileSecret == "" {
		errs = append(errs, errors.New("TURNSTILE_SECRET_KEY is required"))
	} else if cfg.AppEnv == "production" && captcha.IsTestSecret(cfg.TurnstileSecret) {
		// Test secrets pass any dummy token and skip the hostname check.
		errs = append(errs, errors.New("TURNSTILE_SECRET_KEY must be a real secret in production, not a Cloudflare test key"))
	}

	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeKey decodes a base64 secret (from `openssl rand -base64 32`) and
// requires exactly 32 bytes. Errors never include the value.
func decodeKey(name, value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes, base64-encoded (openssl rand -base64 32)", name)
	}
	return key, nil
}

func isLocalHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0", "mailpit":
		return true
	}
	return false
}

// requiresTLS reports whether a libpq sslmode refuses unencrypted connections.
// "prefer" and "allow" silently fall back to plain text, so they don't count.
func requiresTLS(sslmode string) bool {
	switch sslmode {
	case "require", "verify-ca", "verify-full":
		return true
	}
	return false
}
