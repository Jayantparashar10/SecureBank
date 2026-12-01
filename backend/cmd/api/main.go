// Command api is the SecureBank HTTP service. Vercel runs it with $PORT set.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"securebank/internal/accounts"
	"securebank/internal/api"
	"securebank/internal/audit"
	"securebank/internal/auth"
	"securebank/internal/breach"
	"securebank/internal/captcha"
	"securebank/internal/cron"
	"securebank/internal/kyc"
	"securebank/internal/mail"
	"securebank/internal/notify"
	"securebank/internal/otp"
	"securebank/internal/payees"
	"securebank/internal/pin"
	"securebank/internal/platform/config"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/logging"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/staff"
	"securebank/internal/transfers"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		// No logger yet: print the problems and refuse to start.
		fmt.Fprintf(os.Stderr, "invalid configuration:\n%v\n", err)
		os.Exit(1)
	}

	logger := logging.New(os.Stdout, cfg.LogLevel)
	slog.SetDefault(logger)

	if err := run(cfg, logger); err != nil {
		logger.Error("server stopped with an error", "error", err)
		os.Exit(1)
	}
}

func run(cfg config.Config, logger *slog.Logger) error {
	pool, err := db.Open(context.Background(), cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	defer pool.Close()

	smtp, err := mail.NewSender(cfg.SMTP, cfg.MailFrom, pool)
	if err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	sender := notify.Sender{Next: smtp, Pool: pool} // each alert email is also an in-app notification
	sessions := session.New(pool)
	limiter := ratelimit.New(pool)
	dataCipher, err := crypto.NewCipher(cfg.DataKey)
	if err != nil {
		return fmt.Errorf("data cipher: %w", err)
	}
	otpSvc := otp.New(cfg.OTPKey, pool, sender)
	pins := pin.New(pool, cfg.PINPepper)
	payeeSvc := payees.New(payees.Deps{Pool: pool, Sessions: sessions, OTP: otpSvc, Limiter: limiter, TokenKey: cfg.TokenKey, AuditKey: cfg.AuditKey})
	authSvc := auth.NewService(auth.Deps{
		Pool:      pool,
		Sessions:  sessions,
		OTP:       otpSvc,
		Mailer:    sender,
		Captcha:   captcha.New(cfg.TurnstileSecret, cfg.PublicHost),
		Breach:    breach.New(),
		Authn:     auth.NewAuthenticator(pool, dataCipher, cfg.TokenKey),
		PINs:      pins,
		DeviceKey: cfg.DeviceKey,
		AuditKey:  cfg.AuditKey,
		Limiter:   limiter,
	})

	transferSvc := transfers.New(transfers.Deps{Pool: pool, Sessions: sessions, PINs: pins, OTP: otpSvc,
		Payees: payeeSvc, Mailer: sender, StepUp: authSvc, AuditKey: cfg.AuditKey})

	srv := &http.Server{
		Addr: fmt.Sprintf(":%d", cfg.Port),
		Handler: api.NewRouter(cfg.AppEnv != "development", api.Deps{ // behind Vercel: trust X-Forwarded-For
			Sessions: sessions,
			Limiter:  limiter,
			Auth:     auth.NewHandler(authSvc, sessions, limiter),
			KYC:      kyc.NewHandler(kyc.New(pool, dataCipher, cfg.AuditKey), sessions),
			Staff: staff.NewHandler(staff.New(staff.Deps{Pool: pool, Sessions: sessions, Accounts: accounts.New(cfg.AuditKey),
				StepUp: authSvc, Mailer: sender, AuditKey: cfg.AuditKey}), sessions),
			Payees:     payees.NewHandler(payeeSvc, sessions),
			Transfers:  transfers.NewHandler(transferSvc, sessions),
			Accounts:   accounts.NewHandler(accounts.NewViewer(pool, sessions), sessions),
			Notify:     notify.NewHandler(notify.New(pool, sessions), sessions),
			Audit:      audit.NewHandler(pool, sessions, cfg.AuditKey),
			Cron:       cron.New(pool, cfg.AuditKey, transferSvc),
			CronSecret: cfg.CronSecret,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server starting", "port", cfg.Port, "env", cfg.AppEnv)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err // failed to start, e.g. port in use
	case <-ctx.Done():
	}

	logger.Info("shutdown signal received, draining connections")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	logger.Info("server stopped")
	return nil
}
