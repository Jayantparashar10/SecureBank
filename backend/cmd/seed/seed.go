package main

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/kyc"
	"securebank/internal/pin"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/money"
	"securebank/internal/store"
)

// Deps are the keys and services the seed writes with: the same ones the API uses.
type Deps struct {
	Pool     *pgxpool.Pool
	AuditKey []byte
	KYC      *kyc.Service
	PINs     *pin.Service
}

// Options size the seed. Domain is the seeded emails' domain (tests use their own).
type Options struct {
	Customers int
	Days      int // history length; transfers stop yesterday
	Domain    string
}

// Seeded is what the operator needs to sign in: shown once, stored nowhere.
type Seeded struct {
	Password, PIN string
	Staff         map[string]string // role -> customer ID
	Customers     []string          // "email  customer ID  name", in order
	Transfers     int
}

var errAlreadySeeded = errors.New("this database is already seeded (seed.support@ exists); reset it first")

// Obviously fictional: every surname is Example or Sample, every email is at
// a reserved example domain, every customer's mobile is 9000000001 onwards
// and every staff member's 8000000000 onwards.
var firstNames = []string{"Aarav", "Diya", "Kabir", "Meera", "Rohan", "Isha", "Arjun", "Tara", "Vivaan", "Anaya",
	"Dev", "Kiara", "Neil", "Riya", "Ishaan", "Sara", "Aditya", "Myra", "Krish", "Zoya", "Yash", "Pari", "Om", "Nisha", "Veer"}
var remarks = []string{"", "Dinner", "Rent share", "Books", "Movie tickets", "Groceries", "Cab fare", "Birthday gift", "Coffee", "Electricity bill"}

// placeholderID is the KYC document every seeded customer submitted: a minimal PDF.
var placeholderID = []byte("%PDF-1.4\n% SecureBank seed: fictional placeholder, not a real identity document\n%%EOF\n")

func seed(ctx context.Context, d Deps, o Options) (Seeded, error) {
	q := store.New(d.Pool)
	if _, err := q.TreasuryAccount(ctx); err != nil {
		return Seeded{}, fmt.Errorf("no treasury account (run the migrations first): %w", err)
	}
	if _, err := q.GetUserByEmail(ctx, "seed.support@"+o.Domain); err == nil {
		return Seeded{}, errAlreadySeeded
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return Seeded{}, err
	}

	out := Seeded{Password: "seed-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(crypto.RandomBytes(15))),
		Staff: map[string]string{}}
	hash, err := crypto.HashPassword(out.Password)
	if err != nil {
		return Seeded{}, err
	}
	for out.PIN == "" || weakForAny(out.PIN, o.Customers, customerMobile) {
		out.PIN = crypto.RandomDigits(6)
	}

	// Staff: no authenticator, so each enrols one on first sign-in (totp_enroll).
	staff := map[string]store.User{}
	for _, role := range []string{"support", "manager", "auditor"} {
		u, err := newUser(ctx, q, store.SeedUserParams{Role: role, FullName: "Demo " + strings.ToUpper(role[:1]) + role[1:] + " Example",
			Email: "seed." + role + "@" + o.Domain, Mobile: staffMobile(len(staff)), PasswordHash: hash, Status: "active"})
		if err != nil {
			return Seeded{}, err
		}
		staff[role], out.Staff[role] = u, u.CustomerID
	}

	// Customers: through the real KYC submission, then approved by support in
	// one transaction with the account opening (and its welcome credit), as a
	// staff approval does.
	type customer struct {
		user    store.User
		account store.Account
		payees  []store.Account
		ids     []uuid.UUID
	}
	opener := accounts.New(d.AuditKey)
	start, _ := window(time.Now(), o.Days)
	opened := ts(start.Add(-48 * time.Hour)) // before the payees and the history, so the statement reads in order
	customers := make([]*customer, o.Customers)
	for i := range customers {
		first := firstNames[i%len(firstNames)]
		surname := []string{"Example", "Sample"}[i/len(firstNames)%2]
		u, err := newUser(ctx, q, store.SeedUserParams{Role: "customer", FullName: first + " " + surname,
			Email: fmt.Sprintf("seed.customer%02d@%s", i+1, o.Domain), Mobile: customerMobile(i + 1), PasswordHash: hash, Status: "onboarding"})
		if err != nil {
			return Seeded{}, err
		}
		if err := d.PINs.Set(ctx, u.ID, out.PIN); err != nil {
			return Seeded{}, err
		}
		if err := d.KYC.Submit(ctx, u.ID, "national_id", placeholderID); err != nil {
			return Seeded{}, err
		}
		c := &customer{user: u}
		err = db.WithTx(ctx, d.Pool, func(q *store.Queries) error {
			docID, err := q.PendingKYCID(ctx, u.ID)
			if err != nil {
				return err
			}
			reviewer := uuid.NullUUID{UUID: staff["support"].ID, Valid: true}
			if _, err := q.DecideKYC(ctx, store.DecideKYCParams{Status: "approved", Reviewer: reviewer, ID: docID}); err != nil {
				return err
			}
			if _, err := q.SetUserStatusFrom(ctx, store.SetUserStatusFromParams{ToStatus: "active", ID: u.ID, FromStatus: "pending_kyc"}); err != nil {
				return err
			}
			if c.account, err = opener.Open(ctx, q, accounts.Opening{UserID: u.ID, FullName: u.FullName, ApprovedBy: reviewer.UUID, ApproverRole: "support"}); err != nil {
				return err
			}
			if err := q.SeedBackdateOpening(ctx, store.SeedBackdateOpeningParams{AccountID: c.account.ID, At: opened}); err != nil {
				return err
			}
			e := audit.New(ctx, reviewer.UUID, "support", audit.Staff, "kyc_approved")
			e.TargetType, e.TargetID = "kyc_documents", docID.String()
			e.Details = map[string]string{"user_id": u.ID.String(), "account_id": c.account.ID.String(), "seeded": "true"}
			return audit.Append(ctx, q, d.AuditKey, e)
		})
		if err != nil {
			return Seeded{}, err
		}
		customers[i] = c
		out.Customers = append(out.Customers, fmt.Sprintf("%-32s %s  %s", u.Email, u.CustomerID, u.FullName))
	}

	// Payees: the next three customers, active since before the history starts.
	for i, c := range customers {
		for k := 1; k <= 3 && k < len(customers); k++ {
			to := customers[(i+k)%len(customers)]
			err := db.WithTx(ctx, d.Pool, func(q *store.Queries) error {
				id, err := q.SeedPayee(ctx, store.SeedPayeeParams{OwnerUserID: c.user.ID, PayeeAccountID: to.account.ID,
					Nickname: strings.Fields(to.user.FullName)[0], At: ts(start.Add(-24 * time.Hour))})
				if err != nil {
					return err
				}
				c.payees, c.ids = append(c.payees, to.account), append(c.ids, id)
				e := audit.New(ctx, c.user.ID, "customer", audit.Account, "payee_added")
				e.TargetType, e.TargetID = "payees", id.String()
				e.Details = map[string]string{"account_id": to.account.ID.String(), "seeded": "true"}
				return audit.Append(ctx, q, d.AuditKey, e)
			})
			if err != nil {
				return Seeded{}, err
			}
		}
	}

	// History: about one transfer per customer every five days, posted in time
	// order through the ledger. One the balance can't cover is skipped.
	type planned struct {
		at   time.Time
		from *customer
	}
	var plan []planned
	for _, c := range customers {
		if len(c.payees) == 0 {
			continue
		}
		for day := range o.Days {
			if intn(5) == 0 {
				plan = append(plan, planned{start.AddDate(0, 0, day).Add(time.Duration(intn(14*3600)+8*3600) * time.Second), c})
			}
		}
	}
	sort.Slice(plan, func(i, j int) bool { return plan[i].at.Before(plan[j].at) })
	for _, p := range plan {
		k := intn(len(p.from.payees))
		amount := int64(5000 + intn(195000)) // ₹50.00 to ₹1,999.99
		err := db.WithTx(ctx, d.Pool, func(q *store.Queries) error {
			t, err := q.SeedTransfer(ctx, store.SeedTransferParams{Reference: accounts.NewReference(), FromAccountID: p.from.account.ID,
				ToAccountID: p.from.payees[k].ID, PayeeID: uuid.NullUUID{UUID: p.from.ids[k], Valid: true}, InitiatedBy: p.from.user.ID,
				AmountPaise: amount, Remark: remarks[intn(len(remarks))], IdempotencyKey: uuid.NullUUID{UUID: uuid.New(), Valid: true}, At: ts(p.at)})
			if err != nil {
				return err
			}
			if err := accounts.Post(ctx, q, t); err != nil {
				return err
			}
			e := audit.New(ctx, p.from.user.ID, "customer", audit.Money, "transfer_completed")
			e.TargetType, e.TargetID = "transfers", t.ID.String()
			e.Details = map[string]string{"reference": t.Reference, "amount": money.Paise(amount).String(), "seeded": "true"}
			return audit.Append(ctx, q, d.AuditKey, e)
		})
		if errors.Is(err, accounts.ErrInsufficientFunds) {
			continue
		}
		if err != nil {
			return Seeded{}, err
		}
		out.Transfers++
	}
	return out, nil
}

// window is the history's span: the o.Days whole UTC days before today, so
// no seeded transfer counts towards today's limits (or lies in the future).
func window(now time.Time, days int) (start, end time.Time) {
	end = now.UTC().Truncate(24 * time.Hour)
	return end.AddDate(0, 0, -days), end
}

// newUser inserts a seeded user, redrawing the customer ID on a clash.
func newUser(ctx context.Context, q *store.Queries, p store.SeedUserParams) (store.User, error) {
	for range 10 {
		p.CustomerID = "SB" + crypto.RandomDigits(8)
		u, err := q.SeedUser(ctx, p)
		if !errors.Is(err, pgx.ErrNoRows) {
			return u, err
		}
	}
	return store.User{}, errors.New("no free customer ID")
}

// customerMobile and staffMobile are 10 digits for any count, and never the same.
func customerMobile(i int) string { return fmt.Sprintf("9%09d", i) }
func staffMobile(i int) string    { return fmt.Sprintf("8%09d", i) }

func weakForAny(p string, n int, mobile func(int) string) bool {
	for i := 1; i <= n; i++ {
		if pin.Weak(p, mobile(i)) {
			return true
		}
	}
	return false
}

// intn is a uniform random number in [0, n) from crypto/rand (the only
// randomness the project uses, even for demo data).
func intn(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err) // crypto/rand doesn't fail on supported platforms
	}
	return int(v.Int64())
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
