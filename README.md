# SecureBank

A simulated digital bank built to demonstrate secure coding end to end. Customers open an account, pass KYC, add payees and move **virtual money**; bank staff review, approve and audit. Every security control is enforced in code and proven by an automated test or attack.

> No real money moves. All balances are virtual.

## Features

| Area | What it does |
| --- | --- |
| Onboarding | Register (CAPTCHA) → verify email with a code → enrol an authenticator app (QR) and get 10 recovery codes → set a 6-digit Transaction PIN → upload a KYC document |
| Sign-in | Customer ID + password + authenticator code (or a recovery code); CAPTCHA after repeated failures; new-device alerts |
| Accounts | Balances, transaction history with date filters, CSV statements, daily limit usage |
| Payees | Look up by handle or account number, confirm with an emailed code, 10-minute cooling period before first use |
| Transfers | Review → Transaction PIN → emailed code bound to that exact transfer → receipt; fraud rules hold risky transfers for a manager |
| Notifications | Money in/out, sign-ins and security changes, with an unread count |
| Settings | Change password, PIN or email; new recovery codes; sessions, remembered devices and sign-in history; freeze the account |
| Staff console | KYC review, customer lookup, maker-checker requests (freeze, unfreeze, cash deposit, authenticator reset), held transfers, security events |
| Auditor view | Full audit log with filters and a one-click tamper check of the hash chain |

### Roles

| Capability | Customer | Support | Manager | Auditor |
| --- | --- | --- | --- | --- |
| Own accounts, payees, transfers | ✓ | | | |
| Review KYC, look up customers | | ✓ | ✓ | |
| Raise staff requests | | ✓ | ✓ | |
| Approve requests (never their own) | | | ✓ | |
| Release or reject held transfers | | | ✓ | |
| View security events | | ✓ | ✓ | ✓ |
| Read the audit log, verify the chain | | | | ✓ |

## Security

No single stolen secret is enough: signing in needs the password **and** the authenticator, and moving money needs the PIN **and** an emailed code bound to that transfer's ID, accounts and amount.

| Requirement | How it's met | Where |
| --- | --- | --- |
| Input validation | JSON only, unknown fields rejected (no mass assignment), every field checked against a strict pattern; 422 with per-field messages | `backend/internal/platform/httpx/decode.go`, `backend/internal/platform/validate` |
| SQL injection | Every query is a parameterized SQL file (`$1`, `$2`) compiled by sqlc into typed Go functions; pgx sends query and values separately; no string-built SQL anywhere (gosec G201/G202) | `backend/db/queries`, `backend/internal/store` |
| Password storage | Argon2id (19 MiB, t=2, p=1); breached passwords refused via Have I Been Pwned k-anonymity (only 5 hash characters leave the server) | `backend/internal/platform/crypto`, `backend/internal/breach` |
| Secrets at rest | PIN = Argon2id over an HMAC with a secret pepper; codes and tokens stored as HMAC-SHA256; authenticator secrets and KYC files encrypted with AES-256-GCM bound to their record | `backend/internal/platform/crypto` |
| Authentication | TOTP (RFC 6238) with a replay guard; email codes: 5-minute expiry, 3 attempts, single use, bound to their purpose; CAPTCHA (Cloudflare Turnstile, verified server-side) after 3 failures, 15-minute lock after 5; identical answers and timing for unknown customer IDs | `backend/internal/auth`, `backend/internal/otp`, `backend/internal/captcha` |
| Sessions | Server-side sessions; `__Host-` cookie, HttpOnly, Secure, SameSite=Strict; new ID at sign-in; 5-minute idle and 30-minute absolute timeout; one session per user | `backend/internal/session` |
| CSRF | Per-session token on every state change (constant-time compare) plus cross-origin request blocking; single origin, no CORS | `backend/internal/session`, `backend/internal/platform/httpx` |
| Authorization | Access level and role on every route; ownership inside every query (`WHERE id = $1 AND owner = $2`), so another user's data returns 404; maker ≠ checker enforced in code and by a database constraint | `backend/internal/session`, `backend/internal/staff` |
| Money integrity | Integer paise, overflow-checked arithmetic; double-entry, insert-only ledger; accounts row-locked in a fixed order and re-checked under the lock; idempotency keys; daily, hourly and per-transfer limits | `backend/internal/accounts`, `backend/internal/transfers` |
| Audit | Every change audited in the same transaction; entries form an HMAC hash chain, so editing or deleting a row is detected | `backend/internal/audit` |
| Least privilege | The app's database user can only read and insert the ledger and audit log, never update or delete them, and can't change the schema | `backend/db/migrations/00002_app_grants.sql` |
| Browser | Strict Content Security Policy with a per-request nonce; security headers (HSTS, frame denial, nosniff); no raw HTML rendering; no tokens in browser storage | `frontend/src/proxy.ts`, `frontend/next.config.ts` |
| Files | KYC type checked by magic bytes; PDFs with active content refused; path-traversal names refused; download-only with a sandbox policy | `backend/internal/kyc` |
| Logging and errors | Structured JSON logs with secrets redacted by field name; clients get a generic message and a request ID | `backend/internal/platform/logging` |
| Abuse limits | Per-IP and per-user rate limits (global, sign-in, sign-up, forgot password, payee lookup) with `Retry-After` | `backend/internal/platform/ratelimit` |

## Architecture

```
Browser ──► one origin
             ├─ /api/*  → Go API      (backend/)
             └─ /*      → Next.js UI  (frontend/)
Go API ──► PostgreSQL · SMTP (Mailpit locally) · Cloudflare Turnstile · Have I Been Pwned
```

The Go API is the only component that touches the database or outside services, and it makes every security decision. The frontend only presents data and repeats validation for user experience.

**Stack**

- **Backend:** Go, chi, pgx + sqlc, goose migrations, scs sessions, argon2id, pquerna/otp, go-mail, validator.
- **Frontend:** Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS 4, shadcn/ui, TanStack Query, react-hook-form + zod, openapi-fetch.
- **Database:** PostgreSQL 17.
- **API contract:** `contract/openapi.yaml` (OpenAPI 3.0); the frontend's types are generated from it, and a test keeps the router and the contract identical.

## Repository layout

```
backend/
  cmd/api              API server
  cmd/seed             demo data (staff, customers, history)
  db/migrations        schema (goose)
  db/queries           SQL queries (sqlc)
  db/init              local database roles
  internal/            feature packages: auth, session, otp, accounts, transfers, payees, kyc, staff, audit, …
frontend/
  src/                 Next.js app (app/, components/, lib/)
  tests/unit           vitest + Testing Library
  tests/e2e            Playwright
contract/              OpenAPI spec and shared validation cases
security/attack-suite  scripted attacks against a running stack
docker-compose.yml     local PostgreSQL and Mailpit
```

## Running locally

**Requirements:** Go 1.26+, Node 24 with pnpm, Docker, and the `goose` and `sqlc` CLIs.

1. **Start PostgreSQL and Mailpit**
   ```sh
   docker compose up -d
   ```
   PostgreSQL listens on `127.0.0.1:5433`; Mailpit's inbox is at http://localhost:8025 (all emails, including codes, land there).

2. **Configure the API**
   ```sh
   cd backend
   cp .env.example .env    # then fill in the keys, e.g. openssl rand -base64 32 for each 32-byte key
   ```

3. **Migrate and seed**
   ```sh
   goose -dir db/migrations postgres "postgres://sb_migrator:sb_migrator_local@127.0.0.1:5433/securebank?sslmode=disable" up
   set -a; source .env; set +a
   go run ./cmd/seed       # prints the demo password and PIN once
   ```

4. **Run the API** (port 8080)
   ```sh
   set -a; source .env; set +a
   go run ./cmd/api
   ```

5. **Run the frontend** (port 3000)
   ```sh
   cd frontend
   pnpm install
   cp .env.example .env.local   # Cloudflare's test Turnstile key for local use
   pnpm dev
   ```
   Open http://localhost:3000. In development, `/api/*` is forwarded to the API on port 8080.

   For a production build against the local API, set the API origin at build time:
   ```sh
   LOCAL_API_ORIGIN=http://127.0.0.1:8080 pnpm build && pnpm start
   ```

## Testing

**Backend** (tests run against a real PostgreSQL, never mocks):

```sh
cd backend
export TEST_DATABASE_URL='postgres://sb_migrator:sb_migrator_local@127.0.0.1:5433/securebank_test?sslmode=disable'
export TEST_APP_DATABASE_URL='postgres://sb_app:sb_app_local@127.0.0.1:5433/securebank_test?sslmode=disable'
export TEST_MIGRATE_DATABASE_URL='postgres://sb_migrator:sb_migrator_local@127.0.0.1:5433/securebank_migrate_test?sslmode=disable'
export TEST_CRON_DATABASE_URL='postgres://sb_migrator:sb_migrator_local@127.0.0.1:5433/securebank_cron_test?sslmode=disable'
export TEST_CRON_APP_DATABASE_URL='postgres://sb_app:sb_app_local@127.0.0.1:5433/securebank_cron_test?sslmode=disable'
go test -race ./...
golangci-lint run ./...
govulncheck ./...
```

Includes a 500-concurrent-confirmation test that must end with the exact balance and a reconciled ledger.

**Frontend:**

```sh
cd frontend
pnpm lint && pnpm exec tsc --noEmit
pnpm test                       # unit and component tests
pnpm audit --prod
pnpm build && pnpm test:e2e     # Playwright (mocked API)
```

The full-stack browser tests (sign-up, sign-in, transfers, staff console, audit-chain tampering, keyboard-only use and axe accessibility checks at 360 px) need the API, PostgreSQL, Mailpit and a seeded database:

```sh
LOCAL_API_ORIGIN=http://127.0.0.1:8080 NEXT_PUBLIC_TURNSTILE_SITE_KEY=1x00000000000000000000AA pnpm build
E2E_STACK=1 pnpm test:e2e
```

**Attack suite** (API running locally on a seeded database):

```sh
cd security/attack-suite
set -a; source ../../backend/.env; set +a
ATTACK_DATABASE_URL='postgres://sb_migrator:sb_migrator_local@127.0.0.1:5433/securebank?sslmode=disable' \
  go run . -base http://127.0.0.1:8080 -out attack-results.md
```

It runs 16 attack types (82 checks) and requires each one to be refused **and** recorded in the audit log:

SQL injection · stored XSS · IDOR · invalid amounts · mass assignment · brute force · OTP replay · CSRF · session misuse · double spend · idempotency · malicious uploads · privilege escalation · account enumeration · CSV injection · audit-log tampering.

It refuses to run against anything but a local stack.
