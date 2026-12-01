"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { DecisionDialog } from "@/components/staff/DecisionDialog";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { formatDateTime } from "@/lib/format";
import { formatAmount } from "@/lib/money";
import { HOLD_REASONS, useHeldTransfers } from "@/lib/staff/queries";

type Held = components["schemas"]["HeldTransfersPage"]["items"][number];

// Managers only (the route and the API both say so). Release overrules the
// fraud rule but still re-checks the balance and statuses.
export default function HeldTransfersPage() {
  const queryClient = useQueryClient();
  const list = useHeldTransfers();
  const [deciding, setDeciding] = useState<{ item: Held; action: "release" | "reject" } | null>(null);
  const [outcome, setOutcome] = useState<string | null>(null);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];

  async function decide(t: Held, action: "release" | "reject", v: { totp_code: string; reason: string }) {
    const path = { params: { path: { transfer_id: t.transfer_id } } };
    try {
      if (action === "release") {
        const res = await unwrap(api.POST("/staff/transfers/{transfer_id}/release", { ...path, body: { totp_code: v.totp_code } }));
        setOutcome(
          res.status === "completed"
            ? `${t.reference} released: the money was sent.`
            : `${t.reference} couldn't be sent (the balance or an account changed); the customer has been told.`,
        );
      } else {
        await unwrap(api.POST("/staff/transfers/{transfer_id}/reject", { ...path, body: { reason: v.reason } }));
        setOutcome(`${t.reference} rejected: no money moved; the customer has been told.`);
      }
    } finally {
      await queryClient.invalidateQueries({ queryKey: ["staff"] });
    }
  }

  return (
    <div className="grid gap-6">
      <h1 className="text-2xl font-semibold">Held transfers</h1>
      {outcome && <p role="status" className="rounded-lg border px-3 py-2 text-sm">{outcome}</p>}
      {list.isError ? (
        <ErrorNotice error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.data ? (
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">No transfers are waiting for review.</p>
      ) : (
        <ul aria-label="Held transfers" className="divide-y rounded-lg border">
          {items.map((t) => (
            <li key={t.transfer_id} className="flex flex-wrap items-center justify-between gap-3 p-3 text-sm">
              <div className="grid gap-0.5">
                <p className="font-medium">
                  {formatAmount(t.amount)} · <span className="font-mono">{t.reference}</span>
                </p>
                <p className="text-muted-foreground">
                  <span className="font-mono">{t.customer_id}</span> · {HOLD_REASONS[t.hold_reason] ?? t.hold_reason} · {formatDateTime(t.created_at)}
                </p>
              </div>
              <div className="flex gap-2">
                <Button size="sm" onClick={() => setDeciding({ item: t, action: "release" })}>Release</Button>
                <Button size="sm" variant="outline" onClick={() => setDeciding({ item: t, action: "reject" })}>Reject</Button>
              </div>
            </li>
          ))}
        </ul>
      )}
      {list.hasNextPage && (
        <Button variant="outline" onClick={() => void list.fetchNextPage()} disabled={list.isFetchingNextPage}>Load more</Button>
      )}
      <DecisionDialog
        open={deciding !== null}
        onClose={() => setDeciding(null)}
        title={deciding?.action === "release" ? `Release ${deciding.item.reference}?` : `Reject ${deciding?.item.reference ?? ""}?`}
        description={
          deciding?.action === "release"
            ? "The money is sent if the balance still covers it. Confirm with your authenticator."
            : "No money moves. The customer is told it wasn't sent; your reason stays in the audit log."
        }
        needs={deciding?.action === "release" ? "code" : "reason"}
        confirmLabel={deciding?.action === "release" ? "Release" : "Reject"}
        destructive={deciding?.action === "reject"}
        onConfirm={(v) => decide(deciding!.item, deciding!.action, v)}
      />
    </div>
  );
}
