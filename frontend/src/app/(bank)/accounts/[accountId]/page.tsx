"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StatusBadge } from "@/components/bank/StatusBadge";
import { TransactionList } from "@/components/bank/TransactionList";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { statementURL, useAccount, useTransactions, type Range } from "@/lib/accounts/queries";
import { ApiError } from "@/lib/api/errors";
import { formatDateTime, indiaToday } from "@/lib/format";
import { formatAmount } from "@/lib/money";

const PAGE_SIZE = 20;

// The only page that shows the full account number. Another
// customer's account, or a made-up ID, is the API's 404: "not found".
export default function AccountPage() {
  const { accountId } = useParams<{ accountId: string }>();
  const account = useAccount(accountId);

  if (account.error instanceof ApiError && account.error.status === 404) return <AccountNotFound />;
  if (account.isError) return <ErrorNotice error={account.error} onRetry={() => void account.refetch()} />;
  if (!account.data) {
    return (
      <p role="status" className="text-sm text-muted-foreground">
        Loading…
      </p>
    );
  }
  const a = account.data;
  return (
    <div className="grid gap-6">
      <div className="grid gap-1">
        <Link href="/dashboard" prefetch={false} className="text-sm underline underline-offset-4">
          Back to dashboard
        </Link>
        <h1 className="flex items-center gap-3 text-2xl font-semibold capitalize">
          {a.type} account {a.status !== "active" && <StatusBadge status={a.status} />}
        </h1>
      </div>
      <dl className="grid gap-x-8 gap-y-3 rounded-lg border p-4 sm:grid-cols-2">
        <Detail label="Balance">
          <span className="text-2xl font-semibold tabular-nums" data-testid="balance">
            {formatAmount(a.balance)}
          </span>
        </Detail>
        <Detail label="Account number">
          <span className="font-mono">{a.account_number ? groupDigits(a.account_number) : a.masked_number}</span>
        </Detail>
        <Detail label="Handle">{a.handle}</Detail>
        {a.created_at && <Detail label="Opened">{formatDateTime(a.created_at)}</Detail>}
      </dl>
      <Transactions accountId={a.id} />
    </div>
  );
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

const groupDigits = (n: string) => n.replace(/(\d{4})(?=\d)/g, "$1 ");

function Transactions({ accountId }: { accountId: string }) {
  const [draft, setDraft] = useState<Range>({ from: "", to: "" });
  const [range, setRange] = useState<Range>({ from: "", to: "" });
  const tx = useTransactions(accountId, range, PAGE_SIZE);
  const today = indiaToday();
  const fieldErrors = tx.error instanceof ApiError && tx.error.status === 422 ? tx.error.fields : {};

  return (
    <section aria-labelledby="tx-heading" className="grid gap-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="tx-heading" className="font-medium">
          Transactions
        </h2>
        <a href={statementURL(accountId, range)} download className="text-sm underline underline-offset-4">
          Download CSV statement
        </a>
      </div>

      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          setRange(draft);
        }}
      >
        <DateField id="from" label="From" value={draft.from} max={today} error={fieldErrors.from} onChange={(from) => setDraft({ ...draft, from })} />
        <DateField id="to" label="To" value={draft.to} max={today} error={fieldErrors.to} onChange={(to) => setDraft({ ...draft, to })} />
        <Button type="submit" variant="outline">
          Show
        </Button>
        <p className="w-full text-xs text-muted-foreground">
          India dates, both included, at most a year apart. Leave them empty for the last year.
        </p>
      </form>

      {tx.isError ? (
        <ErrorNotice error={tx.error} onRetry={() => void tx.refetch()} />
      ) : !tx.data ? (
        <p role="status" className="text-sm text-muted-foreground">
          Loading…
        </p>
      ) : (
        <>
          <TransactionList items={tx.data.pages.flatMap((p) => p.items)} />
          {tx.hasNextPage && (
            <Button variant="outline" onClick={() => void tx.fetchNextPage()} disabled={tx.isFetchingNextPage}>
              {tx.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          )}
        </>
      )}
    </section>
  );
}

type DateFieldProps = { id: string; label: string; value: string; max: string; error?: string; onChange: (v: string) => void };

function DateField({ id, label, value, max, error, onChange }: DateFieldProps) {
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        type="date"
        value={value}
        max={max}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        onChange={(e) => onChange(e.target.value)}
        className="w-auto"
      />
      {error && (
        <p id={`${id}-error`} role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}

function AccountNotFound() {
  return (
    <div className="grid justify-items-start gap-3">
      <h1 className="text-2xl font-semibold">Account not found</h1>
      <p className="text-muted-foreground">We couldn&apos;t find that account among yours.</p>
      <Link href="/dashboard" prefetch={false} className="text-sm underline underline-offset-4">
        Back to dashboard
      </Link>
    </div>
  );
}
