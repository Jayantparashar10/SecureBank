"use client";

import Link from "next/link";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { useSession } from "@/lib/session/session";
import { useStaffSummary } from "@/lib/staff/queries";

// The staff overview: what waits in each queue.
export default function StaffHome() {
  const { data: me } = useSession();
  const summary = useStaffSummary();
  const s = summary.data;
  const cards = [
    { href: "/staff/kyc", label: "KYC documents to review", count: s?.pending_kyc },
    { href: "/staff/requests", label: "Requests waiting for a manager", count: s?.pending_requests },
    ...(s?.held_transfers != null ? [{ href: "/staff/held-transfers", label: "Transfers held for review", count: s.held_transfers }] : []),
  ];
  return (
    <div className="grid gap-6">
      <div className="grid gap-1">
        <h1 className="text-2xl font-semibold">Staff console</h1>
        {me && <p className="text-muted-foreground">Signed in as {me.user.full_name} ({me.user.role}).</p>}
      </div>
      {summary.isError ? (
        <ErrorNotice error={summary.error} onRetry={() => void summary.refetch()} />
      ) : !s ? (
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-3">
          {cards.map((c) => (
            <li key={c.href}>
              <Link href={c.href} prefetch={false} className="grid gap-1 rounded-lg border p-4 hover:bg-muted/50">
                <span className="text-3xl font-semibold tabular-nums" data-testid="count">{c.count}</span>
                <span className="text-sm text-muted-foreground">{c.label}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
