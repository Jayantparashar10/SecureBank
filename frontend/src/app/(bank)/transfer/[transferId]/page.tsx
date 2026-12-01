"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useParams } from "next/navigation";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StatusBadge } from "@/components/bank/StatusBadge";
import { api } from "@/lib/api/client";
import { ApiError, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { formatDateTime } from "@/lib/format";
import { formatAmount } from "@/lib/money";

type HoldReason = components["schemas"]["HoldReason"];

const HOLD_REASONS: Record<HoldReason, string> = {
  new_payee: "It's a large transfer to a payee added in the last 24 hours.",
  most_of_balance: "It's more than 80% of your balance.",
  new_device: "It's a large transfer soon after a sign-in from a new device.",
};

const STATUS_LABELS: Record<string, string> = {
  awaiting_pin: "Waiting for your PIN",
  awaiting_otp: "Waiting for the emailed code",
  completed: "Completed",
  held: "Under review",
  rejected: "Rejected",
  cancelled: "Cancelled",
  expired: "Expired",
  failed: "Failed",
};

// A transfer's receipt or current state. Another customer's transfer is the
// API's 404, shown as "not found".
export default function TransferDetailPage() {
  const { transferId } = useParams<{ transferId: string }>();
  const transfer = useQuery({
    queryKey: ["transfers", transferId],
    queryFn: () => unwrap(api.GET("/transfers/{transfer_id}", { params: { path: { transfer_id: transferId } } })),
  });

  if (transfer.error instanceof ApiError && transfer.error.status === 404) {
    return (
      <div className="grid justify-items-start gap-3">
        <h1 className="text-2xl font-semibold">Transfer not found</h1>
        <p className="text-muted-foreground">We couldn&apos;t find that transfer among yours.</p>
        <Link href="/dashboard" prefetch={false} className="text-sm underline underline-offset-4">
          Back to dashboard
        </Link>
      </div>
    );
  }
  if (transfer.isError) return <ErrorNotice error={transfer.error} onRetry={() => void transfer.refetch()} />;
  if (!transfer.data) {
    return (
      <p role="status" className="text-sm text-muted-foreground">
        Loading…
      </p>
    );
  }
  const t = transfer.data;
  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <div className="grid gap-1">
        <h1 className="flex flex-wrap items-center gap-3 text-2xl font-semibold">
          Transfer <StatusBadge status={t.status} />
        </h1>
        <p className="font-mono text-sm text-muted-foreground">{t.reference}</p>
      </div>
      {t.status === "held" && t.hold_reason && (
        <p role="note" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
          Our team is checking this transfer before it goes. {HOLD_REASONS[t.hold_reason]} No money has moved yet.
        </p>
      )}
      {t.expires_at && (
        <p className="text-sm text-muted-foreground">
          Not finished: it expires at {formatDateTime(t.expires_at)} unless you complete it.
        </p>
      )}
      <dl className="grid gap-3 rounded-lg border p-4 text-sm">
        <Row label="Amount">
          <span className="text-xl font-semibold tabular-nums" data-testid="amount">
            {formatAmount(t.summary.amount)}
          </span>
        </Row>
        <Row label="From">
          <span className="font-mono">{t.summary.from_masked}</span>
        </Row>
        <Row label="To">{t.summary.payee_masked}</Row>
        {t.remark && <Row label="Remark">{t.remark}</Row>}
        <Row label="Started">{formatDateTime(t.created_at)}</Row>
        {t.completed_at && <Row label="Completed">{formatDateTime(t.completed_at)}</Row>}
      </dl>
      <section aria-labelledby="history-heading" className="grid gap-2">
        <h2 id="history-heading" className="font-medium">
          History
        </h2>
        <ol className="grid gap-1 text-sm">
          {t.history.map((h, i) => (
            <li key={i} className="flex flex-wrap justify-between gap-2">
              <span>{STATUS_LABELS[h.status] ?? h.status}</span>
              <span className="text-muted-foreground">{formatDateTime(h.at)}</span>
            </li>
          ))}
        </ol>
      </section>
      <Link href="/dashboard" prefetch={false} className="text-sm underline underline-offset-4">
        Back to dashboard
      </Link>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
