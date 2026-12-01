package accounts

import (
	"bytes"
	"context"
	"errors"

	"github.com/google/uuid"

	"securebank/internal/platform/money"
	"securebank/internal/store"
)

var (
	ErrInsufficientFunds = errors.New("accounts: balance does not cover the amount")
	ErrAccountInactive   = errors.New("accounts: an account is frozen or closed")
	errNotCompleted      = errors.New("accounts: only a completed transfer is posted")
)

// Post moves a completed transfer's money, inside the caller's transaction:
// both accounts are locked (LockPair: ascending ID order, so two opposite
// transfers can't deadlock), re-read under the lock, checked active, and given
// a debit and a credit row with overflow-checked new balances. A customer account
// never goes below zero; the treasury may.
func Post(ctx context.Context, q *store.Queries, t store.Transfer) error {
	if t.Status != "completed" {
		return errNotCompleted
	}
	from, to, err := LockPair(ctx, q, t.FromAccountID, t.ToAccountID)
	if err != nil {
		return err
	}
	if from.Status != "active" || to.Status != "active" {
		return ErrAccountInactive
	}

	amount := money.Paise(t.AmountPaise)
	fromAfter, err := money.CheckedSub(money.Paise(from.BalancePaise), amount)
	if err != nil {
		return err
	}
	if fromAfter < 0 && from.Type != "treasury" {
		return ErrInsufficientFunds
	}
	toAfter, err := money.CheckedAdd(money.Paise(to.BalancePaise), amount)
	if err != nil {
		return err
	}

	for _, e := range []store.InsertLedgerEntryParams{
		{TransferID: t.ID, AccountID: from.ID, AmountPaise: -int64(amount), BalanceAfterPaise: int64(fromAfter)},
		{TransferID: t.ID, AccountID: to.ID, AmountPaise: int64(amount), BalanceAfterPaise: int64(toAfter)},
	} {
		if err := q.InsertLedgerEntry(ctx, e); err != nil {
			return err
		}
		if err := q.SetBalance(ctx, store.SetBalanceParams{ID: e.AccountID, BalancePaise: e.BalanceAfterPaise}); err != nil {
			return err
		}
	}
	return nil
}

// LockPair locks two accounts (FOR NO KEY UPDATE, see LockAccount) in
// ascending ID order, so two opposite transfers can't deadlock, and returns
// them as (a, b) with their balances read under the lock. Every path that
// locks accounts uses it; locking again in the same transaction is a no-op.
func LockPair(ctx context.Context, q *store.Queries, a, b uuid.UUID) (store.Account, store.Account, error) {
	first, second := a, b
	if bytes.Compare(first[:], second[:]) > 0 { // Postgres orders uuid bytewise too
		first, second = second, first
	}
	locked := map[uuid.UUID]store.Account{}
	for _, id := range []uuid.UUID{first, second} {
		acct, err := q.LockAccount(ctx, id)
		if err != nil {
			return store.Account{}, store.Account{}, err
		}
		locked[id] = acct
	}
	return locked[a], locked[b], nil
}

// Report lists everything that breaks the ledger's invariants.
type Report struct {
	Accounts  []store.AccountsOutOfBalanceRow  // cached balance ≠ sum of ledger rows
	Transfers []store.TransfersOutOfBalanceRow // completed without exactly ±amount, or rows on an unposted transfer
}

// OK is true when nothing is out of balance.
func (r Report) OK() bool { return len(r.Accounts) == 0 && len(r.Transfers) == 0 }

// Reconcile checks the whole ledger (the cleanup cron job records a mismatch as
// a security event).
func Reconcile(ctx context.Context, q *store.Queries) (Report, error) {
	var r Report
	var err error
	if r.Accounts, err = q.AccountsOutOfBalance(ctx); err != nil {
		return Report{}, err
	}
	r.Transfers, err = q.TransfersOutOfBalance(ctx)
	return r, err
}
