"use client";

import { useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StatusBadge } from "@/components/bank/StatusBadge";
import { DecisionDialog } from "@/components/staff/DecisionDialog";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, unwrap } from "@/lib/api/errors";
import { formatDateTime } from "@/lib/format";
import { DOC_TYPES, useKYC } from "@/lib/staff/queries";

// One KYC document. The file is only ever downloaded (an attachment from the
// API, sandboxed), never shown in the page.
export default function KYCDetailPage() {
  const { kycId } = useParams<{ kycId: string }>();
  const queryClient = useQueryClient();
  const kyc = useKYC(kycId);
  const [dialog, setDialog] = useState<"approve" | "reject" | null>(null);
  const [decided, setDecided] = useState<string | null>(null);

  async function decide(decision: "approve" | "reject", reason: string) {
    try {
      const res = await unwrap(
        api.POST("/staff/kyc/{kyc_id}/decision", {
          params: { path: { kyc_id: kycId } },
          body: decision === "approve" ? { decision } : { decision, reason },
        }),
      );
      setDecided(
        res.status === "approved"
          ? `Approved. The customer's account ${res.account_masked ?? ""} is open with the ₹10,000.00 welcome credit.`
          : "Rejected. The customer can upload another document.",
      );
    } finally {
      await queryClient.invalidateQueries({ queryKey: ["staff"] });
    }
  }

  if (kyc.error instanceof ApiError && kyc.error.status === 404) {
    return <p className="text-muted-foreground">That KYC document doesn&apos;t exist.</p>;
  }
  if (kyc.isError) return <ErrorNotice error={kyc.error} onRetry={() => void kyc.refetch()} />;
  if (!kyc.data) return <p role="status" className="text-sm text-muted-foreground">Loading…</p>;
  const k = kyc.data;
  const c = k.customer;
  return (
    <div className="mx-auto grid w-full max-w-2xl gap-6">
      <div className="grid gap-1">
        <Link href="/staff/kyc" prefetch={false} className="text-sm underline underline-offset-4">Back to the queue</Link>
        <h1 className="flex flex-wrap items-center gap-3 text-2xl font-semibold">
          {c.full_name} <StatusBadge status={k.status} />
        </h1>
      </div>
      <dl className="grid gap-x-8 gap-y-2 rounded-lg border p-4 text-sm sm:grid-cols-2">
        <Item label="Customer ID"><span className="font-mono">{c.customer_id}</span></Item>
        <Item label="Joined">{formatDateTime(c.joined_at)}</Item>
        <Item label="Email">{c.email_masked}</Item>
        <Item label="Mobile">{c.mobile_masked}</Item>
        <Item label="Document">{DOC_TYPES[k.doc_type]}</Item>
        <Item label="Uploaded">{formatDateTime(k.uploaded_at)}</Item>
        <Item label="File">{k.mime}, {Math.ceil(k.size_bytes / 1024)} KB</Item>
        <Item label="SHA-256"><span className="font-mono text-xs break-all">{k.sha256}</span></Item>
        {k.reject_reason && <Item label="Rejected because">{k.reject_reason}</Item>}
      </dl>
      <p className="text-sm">
        <a href={`/api/staff/kyc/${encodeURIComponent(kycId)}/document`} download className="underline underline-offset-4">
          Download the document
        </a>{" "}
        <span className="text-muted-foreground">(each download is recorded in the audit log)</span>
      </p>
      {decided ? (
        <p role="status" className="rounded-lg border border-emerald-600/30 px-3 py-2 text-sm">{decided}</p>
      ) : (
        k.status === "pending" && (
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setDialog("approve")}>Approve</Button>
            <Button variant="outline" onClick={() => setDialog("reject")}>Reject</Button>
          </div>
        )
      )}
      <DecisionDialog
        open={dialog === "approve"}
        onClose={() => setDialog(null)}
        title="Approve this customer?"
        description="Their savings account opens with a ₹10,000.00 welcome credit."
        needs="none"
        confirmLabel="Approve"
        onConfirm={() => decide("approve", "")}
      />
      <DecisionDialog
        open={dialog === "reject"}
        onClose={() => setDialog(null)}
        title="Reject this document?"
        description="The customer sees your reason and can upload another document."
        needs="reason"
        confirmLabel="Reject"
        destructive
        onConfirm={({ reason }) => decide("reject", reason)}
      />
    </div>
  );
}

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
