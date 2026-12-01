package api

import (
	"context"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/auth"
	"securebank/internal/cron"
	"securebank/internal/kyc"
	"securebank/internal/notify"
	"securebank/internal/payees"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/session"
	"securebank/internal/staff"
	"securebank/internal/transfers"
)

const contractFile = "../../../contract/openapi.yaml"

var (
	contractPath   = regexp.MustCompile(`^  (/\S*):\s*$`)
	contractMethod = regexp.MustCompile(`^    (get|put|post|patch|delete|head|options):\s*$`)
)

// contractRoutes reads "METHOD /api/path" for every operation in the contract.
// The paths section has a fixed layout (path keys at two spaces, methods at
// four), so it is read line by line instead of pulling in a YAML library.
func contractRoutes(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(contractFile)
	if err != nil {
		t.Fatalf("read contract: %v", err)
	}

	var routes []string
	inPaths, path := false, ""
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "paths:":
			inPaths = true
		case !inPaths:
		case len(line) > 0 && line[0] != ' ' && line[0] != '#':
			inPaths = false // the next top-level key
		case contractPath.MatchString(line):
			path = contractPath.FindStringSubmatch(line)[1]
		case contractMethod.MatchString(line):
			if path == "" {
				t.Fatalf("contract: method before any path: %q", line)
			}
			routes = append(routes, strings.ToUpper(contractMethod.FindStringSubmatch(line)[1])+" /api"+path)
		}
	}
	if len(routes) < 50 {
		t.Fatalf("read only %d operations from the contract; has its layout changed?", len(routes))
	}
	slices.Sort(routes)
	return routes
}

// routerRoutes lists every route the real router serves, cron and audit included.
func routerRoutes(t *testing.T) []string {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none") // never connects
	if err != nil {
		t.Fatal(err)
	}
	sessions, limiter := session.New(pool), ratelimit.New(pool)
	h := NewRouter(false, Deps{Sessions: sessions, Limiter: limiter, Auth: auth.NewHandler(nil, sessions, limiter),
		KYC: kyc.NewHandler(nil, sessions), Staff: staff.NewHandler(nil, sessions), Payees: payees.NewHandler(nil, sessions),
		Transfers: transfers.NewHandler(nil, sessions), Accounts: accounts.NewHandler(nil, sessions),
		Notify: notify.NewHandler(nil, sessions), Audit: audit.NewHandler(pool, sessions, nil),
		Cron: cron.New(pool, nil, nil), CronSecret: "unused"})

	var routes []string
	err = chi.Walk(h.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, method+" "+route)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(routes)
	return routes
}

// TestRouterMatchesContract: every operation in contract/openapi.yaml exists in
// the router, and the router exposes nothing the contract doesn't list.
func TestRouterMatchesContract(t *testing.T) {
	want, got := contractRoutes(t), routerRoutes(t)
	for _, r := range want {
		if !slices.Contains(got, r) {
			t.Errorf("in the contract but not served: %s", r)
		}
	}
	for _, r := range got {
		if !slices.Contains(want, r) {
			t.Errorf("served but not in the contract: %s", r)
		}
	}
}
