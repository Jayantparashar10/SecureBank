"use client";

import { formatTime } from "@/lib/format";
import { payable, usePayees } from "@/lib/payees/queries";

type Props = {
  id: string;
  value: string;
  onChange: (payeeId: string) => void;
  invalid?: boolean;
  describedBy?: string;
};

// The payee choice on the transfer screen: every payee is listed, but
// only active ones can be chosen; a cooling one says when it becomes usable.
export function PayeeSelect({ id, value, onChange, invalid, describedBy }: Props) {
  const payees = usePayees();
  const list = payees.data ?? [];
  return (
    <select
      id={id}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm aria-invalid:border-destructive"
    >
      <option value="">{payees.isPending ? "Loading payees…" : list.length ? "Choose a payee" : "No payees yet"}</option>
      {list.map((p) => (
        <option key={p.id} value={p.id} disabled={!payable(p)}>
          {p.nickname} ({p.masked_number})
          {p.status === "cooling" && p.active_at ? ` — available at ${formatTime(Date.parse(p.active_at))} IST` : ""}
          {p.status === "pending_otp" ? " — not confirmed" : ""}
        </option>
      ))}
    </select>
  );
}
