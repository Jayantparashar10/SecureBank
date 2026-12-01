"use client";

import Link from "next/link";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { LimitsCard } from "@/components/bank/LimitsCard";
import { StatusBadge } from "@/components/bank/StatusBadge";
import { TransactionList } from "@/components/bank/TransactionList";
import { useAccounts, useTransactions } from "@/lib/accounts/queries";
import type { components } from "@/lib/api/schema";
import { formatAmount } from "@/lib/money";
import { useSession } from "@/lib/session/session";

type Account = components["schemas"]["Account"];

const NO_RANGE = { from: "", to: "" };

export default function DashboardPage() {
  const { data: me } = useSession();
  const accounts = useAccounts();
  const main = accounts.data?.find((a) => a.type === "savings");

  return (
    <div className="grid gap-6">
      <h1 className="text-2xl font-semibold">Hello, {me?.user.full_name.split(" ")[0]}</h1>

      <section aria-labelledby="accounts-heading" className="grid gap-3">
        <h2 id="accounts-heading" className="font-medium">
          Your accounts
        </h2>
        {accounts.isError ? (
          <ErrorNotice error={accounts.error} onRetry={() => void accounts.refetch()} />
        ) : !accounts.data ? (
          <p role="status" className="text-sm text-muted-foreground">
            Loading…
          </p>
        ) : accounts.data.length === 0 ? (
          <p className="text-sm text-muted-foreground">You have no accounts yet.</p>
        ) : (
          <ul className="grid gap-3 sm:grid-cols-2">
            {accounts.data.map((a) => (
              <li key={a.id}>
                <AccountCard account={a} />
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        {main && <RecentTransactions account={main} />}
        <LimitsCard />
      </div>
    </div>
  );
}

function AccountCard({ account: a }: { account: Account }) {
  return (
    <Link
      href={`/accounts/${a.id}`}
      prefetch={false}
      className="grid gap-1 rounded-lg border p-4 hover:bg-muted/50 focus-visible:outline-2 focus-visible:outline-ring"
    >
      <span className="flex items-center justify-between gap-2 text-sm text-muted-foreground">
        <span className="capitalize">{a.type} account</span>
        {a.status !== "active" && <StatusBadge status={a.status} />}
      </span>
      <span className="text-2xl font-semibold tabular-nums" data-testid="balance">
        {formatAmount(a.balance)}
      </span>
      <span className="text-sm text-muted-foreground">
        <span className="sr-only">Account number ending </span>
        <span className="font-mono">{a.masked_number}</span> · {a.handle}
      </span>
    </Link>
  );
}

function RecentTransactions({ account }: { account: Account }) {
  const recent = useTransactions(account.id, NO_RANGE, 5);
  return (
    <section aria-labelledby="recent-heading" className="grid content-start gap-3">
      <div className="flex items-baseline justify-between gap-2">
        <h2 id="recent-heading" className="font-medium">
          Recent transactions
        </h2>
        <Link href={`/accounts/${account.id}`} prefetch={false} className="text-sm underline underline-offset-4">
          See all
        </Link>
      </div>
      {recent.isError ? (
        <ErrorNotice error={recent.error} onRetry={() => void recent.refetch()} />
      ) : !recent.data ? (
        <p role="status" className="text-sm text-muted-foreground">
          Loading…
        </p>
      ) : (
        <TransactionList items={recent.data.pages[0].items} />
      )}
    </section>
  );
}
