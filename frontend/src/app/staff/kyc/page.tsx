"use client";

import Link from "next/link";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StatusBadge } from "@/components/bank/StatusBadge";
import { StatusTabs } from "@/components/staff/StatusTabs";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";
import { DOC_TYPES, type KYCStatus, useKYCQueue } from "@/lib/staff/queries";

export default function KYCQueuePage() {
  const [status, setStatus] = useState<KYCStatus>("pending");
  const queue = useKYCQueue(status);
  const items = queue.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <div className="grid gap-6">
      <h1 className="text-2xl font-semibold">KYC review</h1>
      <StatusTabs label="Status" value={status} onChange={setStatus}
        options={[{ value: "pending", label: "Waiting" }, { value: "approved", label: "Approved" }, { value: "rejected", label: "Rejected" }]} />
      {queue.isError ? (
        <ErrorNotice error={queue.error} onRetry={() => void queue.refetch()} />
      ) : !queue.data ? (
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nothing here.</p>
      ) : (
        <>
          <ul aria-label="KYC documents" className="divide-y rounded-lg border">
            {items.map((k) => (
              <li key={k.kyc_id}>
                <Link href={`/staff/kyc/${k.kyc_id}`} prefetch={false} className="flex flex-wrap items-center justify-between gap-2 p-3 text-sm hover:bg-muted/50">
                  <span className="grid gap-0.5">
                    <span className="font-medium">{k.full_name}</span>
                    <span className="text-muted-foreground">
                      <span className="font-mono">{k.customer_id}</span> · {DOC_TYPES[k.doc_type]} · uploaded {formatDateTime(k.uploaded_at)}
                    </span>
                  </span>
                  <StatusBadge status={k.status} />
                </Link>
              </li>
            ))}
          </ul>
          {queue.hasNextPage && (
            <Button variant="outline" onClick={() => void queue.fetchNextPage()} disabled={queue.isFetchingNextPage}>
              Load more
            </Button>
          )}
        </>
      )}
    </div>
  );
}
