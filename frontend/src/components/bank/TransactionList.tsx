import { StatusBadge } from "@/components/bank/StatusBadge";
import type { components } from "@/lib/api/schema";
import { formatDateTime } from "@/lib/format";
import { formatAmount } from "@/lib/money";

type Transaction = components["schemas"]["TransactionsPage"]["items"][number];

// Transactions, newest first. Names and remarks are plain text.
export function TransactionList({ items }: { items: Transaction[] }) {
  if (items.length === 0) return <p className="text-sm text-muted-foreground">No transactions in this period.</p>;
  return (
    <ul className="divide-y rounded-lg border">
      {items.map((t) => (
        <li key={t.id} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 p-3 text-sm">
          <div className="grid min-w-0 flex-1 gap-0.5">
            <p className="truncate font-medium">
              {t.direction === "credit" ? "From " : "To "}
              {t.counterparty_masked}
            </p>
            {t.remark && <p className="truncate text-muted-foreground">{t.remark}</p>}
            <p className="text-xs text-muted-foreground">
              {formatDateTime(t.created_at)} · {t.reference}
            </p>
          </div>
          <div className="grid justify-items-end gap-0.5">
            <p className={t.direction === "credit" ? "font-medium text-emerald-700 dark:text-emerald-400" : "font-medium"}>
              <span className="sr-only">{t.direction === "credit" ? "Received " : "Sent "}</span>
              <span aria-hidden="true">{t.direction === "credit" ? "+ " : "− "}</span>
              {formatAmount(t.amount)}
            </p>
            {t.status !== "completed" && <StatusBadge status={t.status} />}
            {t.balance_after && (
              <p className="text-xs text-muted-foreground">Balance {formatAmount(t.balance_after)}</p>
            )}
          </div>
        </li>
      ))}
    </ul>
  );
}
