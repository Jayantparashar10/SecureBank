// Command seed fills a database with obviously fictional demo data: the
// three staff roles, customers with approved KYC, payees and months of
// transfers, all posted through the ledger service.
//
//	set -a; source .env; set +a; go run ./cmd/seed [--customers 50] [--days 90] [--allow-prod]
//
// It refuses APP_ENV=production unless --allow-prod is given, and refuses a
// database that is already seeded. The one password and PIN shared by every
// seeded user are random, printed once and stored nowhere.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"securebank/internal/kyc"
	"securebank/internal/pin"
	"securebank/internal/platform/config"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	allowProd := fs.Bool("allow-prod", false, "allow APP_ENV=production")
	customers := fs.Int("customers", 50, "number of customers")
	days := fs.Int("days", 90, "days of transfer history")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *customers < 1 || *days < 1 {
		return fmt.Errorf("--customers and --days must be at least 1")
	}
	if err := refuseProduction(getenv("APP_ENV"), *allowProd); err != nil { // before anything else is read
		return err
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}

	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	cipher, err := crypto.NewCipher(cfg.DataKey)
	if err != nil {
		return err
	}
	out, err := seed(ctx, Deps{Pool: pool, AuditKey: cfg.AuditKey, KYC: kyc.New(pool, cipher, cfg.AuditKey), PINs: pin.New(pool, cfg.PINPepper)},
		Options{Customers: *customers, Days: *days, Domain: "example.com"})
	if err != nil {
		return err
	}
	fmt.Printf("Seeded %d customers and %d transfers.\n", len(out.Customers), out.Transfers)
	fmt.Printf("Staff (enrol an authenticator at first sign-in): support %s, manager %s, auditor %s\n",
		out.Staff["support"], out.Staff["manager"], out.Staff["auditor"])
	fmt.Println("Customers:")
	for _, c := range out.Customers {
		fmt.Println("  " + c)
	}
	fmt.Printf("Password for every seeded user: %s\nTransaction PIN for every customer: %s\n(Shown once; not stored anywhere.)\n", out.Password, out.PIN)
	return nil
}

func refuseProduction(appEnv string, allowProd bool) error {
	if appEnv == "production" && !allowProd {
		return fmt.Errorf("APP_ENV=production: refusing to seed without --allow-prod")
	}
	return nil
}
