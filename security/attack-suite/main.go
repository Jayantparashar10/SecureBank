// Command attack-suite runs SecureBank's attack cases against a local stack and
// writes a pass/fail markdown table. Each case must be blocked, and the
// request's audit entry is looked up by its X-Request-ID.
//
// Attacks go over HTTP only. The local database (as sb_migrator) is used for
// setup and checks (resetting the seeded users and the suite's own per-IP
// counters, reading audit entries and balances, the audit-tamper case's direct
// edit), so it refuses any non-local target.
//
//	cd backend && set -a; source .env; set +a; cd ../security/attack-suite
//	ATTACK_DATABASE_URL=postgres://sb_migrator:...@127.0.0.1:5433/securebank go run . [-base http://127.0.0.1:8080] [-out results.md]
//
// Needs: the API running with Mailpit and Cloudflare's Turnstile test secret,
// a database filled by cmd/seed, and CRON_SECRET (for the reconciliation).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	base := flag.String("base", "http://127.0.0.1:8080", "API base URL (local only)")
	mailpit := flag.String("mailpit", "http://127.0.0.1:8025", "Mailpit URL")
	out := flag.String("out", "attack-results.md", "markdown results file")
	flag.Parse()
	failed, err := run(*base, *mailpit, os.Getenv("ATTACK_DATABASE_URL"), os.Getenv("CRON_SECRET"), *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "attack-suite:", err)
		os.Exit(2)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func run(base, mailpit, dbURL, cronSecret, out string) (int, error) {
	for _, u := range []string{base, mailpit, dbURL} {
		if err := local(u); err != nil {
			return 0, err
		}
	}
	if cronSecret == "" {
		return 0, errors.New("CRON_SECRET is not set (source backend/.env)")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	host, _ := url.Parse(base)
	s := &suite{env: &env{base: strings.TrimRight(base, "/"), mailpit: strings.TrimRight(mailpit, "/"), db: db, ip: hostIP(host.Hostname())}}
	started := time.Now()

	// ---- setup: sign in the fixtures in parallel ----
	fmt.Println("setting up fixtures (authenticator enrolment through Mailpit)…")
	if err := s.resetIPLimits("global", "login", "register"); err != nil {
		return 0, err
	}
	emails, err := s.pickCustomers(8)
	if err != nil {
		return 0, err
	}
	var f fixtures
	people := []**person{&f.attacker, &f.victim, &f.pinTarget, &f.otpTarget, &f.replay, &f.spender, &f.sessions, &f.lockout}
	for i, email := range emails {
		if *people[i], err = s.prepare(email); err != nil {
			return 0, err
		}
	}
	for role, p := range map[string]**person{"support": &f.support, "manager": &f.manager, "auditor": &f.auditor} {
		if *p, err = s.prepare("seed." + role + "@example.com"); err != nil {
			return 0, fmt.Errorf("%w (run cmd/seed first)", err)
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	setup := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				errs <- err
			}
		}()
	}
	for _, p := range []*person{f.attacker, f.pinTarget, f.otpTarget, f.replay, f.spender} {
		setup(func() error {
			if err := s.enrol(p); err != nil {
				return err
			}
			return s.setPIN(p)
		})
	}
	for _, p := range []*person{f.sessions, f.support, f.manager, f.auditor} {
		setup(func() error { return s.enrol(p) })
	}
	setup(func() (err error) { f.newcomer, err = s.register("Attack Suite Newcomer"); return err })
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return 0, fmt.Errorf("setup: %w", err)
	}

	// The session case waits out the idle timeout alongside the rest.
	idleDone := make(chan struct{})
	go s.sessions(f, idleDone)
	time.Sleep(time.Second) // let it sign in before the login budget is reset

	// ---- the attacks ----
	if err := s.resetIPLimits("login", "register"); err != nil {
		return 0, err
	}
	for _, c := range []struct {
		name string
		run  func(fixtures)
	}{
		{"SQL injection", s.sqlInjection}, {"Stored XSS", s.storedXSS}, {"IDOR", s.idor}, {"Amounts", s.amounts},
		{"Mass assignment", s.massAssignment}, {"Brute force", s.bruteForce}, {"OTP replay", s.otpReplay}, {"CSRF", s.csrf},
		{"Idempotency", s.idempotency}, {"File upload", s.fileUpload}, {"Privilege escalation", s.privilegeEscalation},
		{"Enumeration", s.enumeration}, {"CSV injection", s.csvInjection}, {"Audit tamper", s.auditTamper},
	} {
		fmt.Println("case:", c.name)
		c.run(f)
	}
	fmt.Println("waiting for the idle-timeout check…")
	<-idleDone
	// Last: the 500-request burst spends this minute's per-IP budget, so
	// nothing else of the suite's may run in the same minute.
	fmt.Println("case: Double spend")
	s.doubleSpend(f)
	if err := s.resetIPLimits("global"); err != nil {
		return 0, err
	}
	s.reconciliation(cronSecret)

	failed, err := s.write(out, started)
	fmt.Printf("%d checks, %d failed; results in %s\n", len(s.checks), failed, out)
	return failed, err
}

// local refuses anything but a loopback host: the suite resets passwords and edits the audit log.
func local(raw string) error {
	if raw == "" {
		return errors.New("ATTACK_DATABASE_URL is not set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	ip := net.ParseIP(hostIP(u.Hostname()))
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-local target %q: the attack suite resets users and edits the audit log", u.Host)
	}
	return nil
}

func hostIP(host string) string {
	if host == "localhost" {
		return "127.0.0.1"
	}
	return host
}

func (s *suite) write(path string, started time.Time) (int, error) {
	var b strings.Builder
	failed := 0
	for _, c := range s.checks {
		if !c.Pass {
			failed++
		}
	}
	fmt.Fprintf(&b, "# SecureBank attack suite\n\nRun %s against `%s` (%s). **%d of %d checks passed.**\n\n",
		started.UTC().Format(time.RFC3339), s.base, time.Since(started).Round(time.Second), len(s.checks)-failed, len(s.checks))
	b.WriteString("Each attack must be refused and the audit entry its request wrote (found by `X-Request-ID`) must match. " +
		"Double spend: 500 concurrent confirms of one transfer (500 separate transfers can't reach the API at once: " +
		"5 per hour and one live code per customer; `TestFiveHundredConcurrentConfirms` in `internal/transfers` covers that on the service).\n\n")
	b.WriteString("| Case | Attack | Expected | Got | Audit entries | Result |\n| --- | --- | --- | --- | --- | --- |\n")
	esc := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ") }
	for _, c := range s.checks {
		result := "PASS"
		if !c.Pass {
			result = "**FAIL**"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", esc(c.Case), esc(c.Attack), esc(c.Expected), esc(c.Got), esc(c.Audit), result)
	}
	return failed, os.WriteFile(path, []byte(b.String()), 0o600)
}
