import { StatusBadge } from "@/components/bank/StatusBadge";
import type { components } from "@/lib/api/schema";
import { formatDateTime } from "@/lib/format";
import { formatAmount } from "@/lib/money";

type Lookup = components["schemas"]["CustomerLookup"];

// A customer as staff see them: contact details and account numbers masked.
export function CustomerCard({ data }: { data: Lookup }) {
  const c = data.customer;
  return (
    <div className="grid gap-3 rounded-lg border p-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-base font-medium">{c.full_name}</span>
        <span className="font-mono text-muted-foreground">{c.customer_id}</span>
        <StatusBadge status={data.status} />
      </div>
      <p className="text-muted-foreground">
        {c.email_masked} · {c.mobile_masked} · joined {formatDateTime(c.joined_at)} · KYC: {data.kyc_status}
      </p>
      {data.accounts.length > 0 && (
        <ul aria-label="Accounts" className="divide-y rounded-lg border">
          {data.accounts.map((a) => (
            <li key={a.id} className="flex flex-wrap items-center justify-between gap-2 p-2">
              <span>
                <span className="font-mono">{a.masked_number}</span> · {a.handle}
              </span>
              <span className="flex items-center gap-2">
                <span className="tabular-nums">{formatAmount(a.balance)}</span>
                <StatusBadge status={a.status} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
