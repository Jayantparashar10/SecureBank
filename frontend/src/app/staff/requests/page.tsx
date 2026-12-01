"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useForm, useWatch } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StatusBadge } from "@/components/bank/StatusBadge";
import { TextField } from "@/components/bank/TextField";
import { Done, Section } from "@/components/settings/fields";
import { DecisionDialog } from "@/components/staff/DecisionDialog";
import { StatusTabs } from "@/components/staff/StatusTabs";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api/client";
import { applyFieldErrors, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { formatDateTime } from "@/lib/format";
import { compareAmounts, formatAmount } from "@/lib/money";
import { useSession } from "@/lib/session/session";
import { REQUEST_TYPES, type RequestStatus, type RequestType, useCustomer, useRequests } from "@/lib/staff/queries";
import { amountField, customerIdField, textField } from "@/lib/validation/rules";

type Item = components["schemas"]["StaffRequestsPage"]["items"][number];

// Maker-checker: anyone raises; only a manager who didn't raise it decides.
export default function RequestsPage() {
  const { data: me } = useSession();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<RequestStatus>("pending");
  const [deciding, setDeciding] = useState<{ item: Item; action: "approve" | "reject" } | null>(null);
  const list = useRequests(status);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const canDecide = (r: Item) => me?.user.role === "manager" && r.status === "pending" && r.maker_customer_id !== me.user.customer_id;

  async function decide(r: Item, action: "approve" | "reject", v: { totp_code: string; reason: string }) {
    const path = { params: { path: { request_id: r.request_id } } };
    try {
      if (action === "approve") await unwrap(api.POST("/staff/requests/{request_id}/approve", { ...path, body: { totp_code: v.totp_code } }));
      else await unwrap(api.POST("/staff/requests/{request_id}/reject", { ...path, body: { reason: v.reason } }));
    } finally {
      await queryClient.invalidateQueries({ queryKey: ["staff"] });
    }
  }

  return (
    <div className="grid gap-6">
      <h1 className="text-2xl font-semibold">Requests</h1>
      <RaiseRequest />
      <section aria-labelledby="list-heading" className="grid gap-3">
        <h2 id="list-heading" className="font-medium">Requests</h2>
        <StatusTabs label="Status" value={status} onChange={setStatus}
          options={[{ value: "pending", label: "Waiting" }, { value: "approved", label: "Approved" }, { value: "rejected", label: "Rejected" }, { value: "expired", label: "Expired" }]} />
        {list.isError ? (
          <ErrorNotice error={list.error} onRetry={() => void list.refetch()} />
        ) : !list.data ? (
          <p role="status" className="text-sm text-muted-foreground">Loading…</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing here.</p>
        ) : (
          <ul aria-label="Requests" className="divide-y rounded-lg border">
            {items.map((r) => (
              <li key={r.request_id} className="flex flex-wrap items-start justify-between gap-3 p-3 text-sm">
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <p className="font-medium">
                    {REQUEST_TYPES[r.type]} · <span className="font-mono">{r.target_customer_id}</span>
                    {r.account_masked && <> · <span className="font-mono">{r.account_masked}</span></>}
                    {r.amount && <> · {formatAmount(r.amount)}</>}
                  </p>
                  <p className="break-words">{r.reason}</p>
                  <p className="text-xs text-muted-foreground">
                    Raised by <span className="font-mono">{r.maker_customer_id}</span>
                    {r.maker_customer_id === me?.user.customer_id && " (you)"} · {formatDateTime(r.created_at)} · expires {formatDateTime(r.expires_at)}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {r.status !== "pending" && <StatusBadge status={r.status} />}
                  {canDecide(r) && (
                    <>
                      <Button size="sm" onClick={() => setDeciding({ item: r, action: "approve" })}>Approve</Button>
                      <Button size="sm" variant="outline" onClick={() => setDeciding({ item: r, action: "reject" })}>Reject</Button>
                    </>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
        {list.hasNextPage && (
          <Button variant="outline" onClick={() => void list.fetchNextPage()} disabled={list.isFetchingNextPage}>Load more</Button>
        )}
      </section>
      <DecisionDialog
        open={deciding !== null}
        onClose={() => setDeciding(null)}
        title={deciding?.action === "approve" ? `Approve: ${deciding ? REQUEST_TYPES[deciding.item.type] : ""}?` : "Reject this request?"}
        description={deciding?.action === "approve" ? "It takes effect at once. Confirm with your authenticator." : "The reason is kept in the audit log."}
        needs={deciding?.action === "approve" ? "code" : "reason"}
        confirmLabel={deciding?.action === "approve" ? "Approve" : "Reject"}
        destructive={deciding?.action === "reject"}
        onConfirm={(v) => decide(deciding!.item, deciding!.action, v)}
      />
    </div>
  );
}

type RaiseForm = { type: RequestType | ""; target_customer_id: string; account_id: string; amount: string; reason: string };
const emptyRaise: RaiseForm = { type: "", target_customer_id: "", account_id: "", amount: "", reason: "" };
const DEPOSIT_MAX = "100000.00";

function RaiseRequest() {
  const queryClient = useQueryClient();
  const [lookupId, setLookupId] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  const form = useForm<RaiseForm>({ defaultValues: emptyRaise });
  const { errors, isSubmitting } = form.formState;
  const type = useWatch({ control: form.control, name: "type" });
  const needsAccount = type !== "" && type !== "reset_authenticator";
  const customer = useCustomer(needsAccount ? lookupId : null);

  async function submit(v: RaiseForm) {
    setError(null);
    setDone(false);
    const body = {
      type: v.type as RequestType,
      target_customer_id: v.target_customer_id,
      reason: v.reason.trim(),
      ...(needsAccount ? { account_id: v.account_id } : {}),
      ...(v.type === "cash_deposit" ? { amount: v.amount } : {}),
    };
    try {
      await unwrap(api.POST("/staff/requests", { body }));
      form.reset(emptyRaise);
      setLookupId(null);
      setDone(true);
      await queryClient.invalidateQueries({ queryKey: ["staff"] });
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <Section id="raise" title="Raise a request" description="A manager other than you approves it, within 24 hours.">
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <div className="grid gap-1.5">
          <Label htmlFor="type">Type</Label>
          <select id="type" aria-invalid={errors.type ? true : undefined}
            className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm aria-invalid:border-destructive"
            {...form.register("type", { required: "Choose the type." })}>
            <option value="">Choose…</option>
            {Object.entries(REQUEST_TYPES).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          {errors.type && <p role="alert" className="text-sm text-destructive">{errors.type.message}</p>}
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-48 flex-1">
            <TextField label="Customer ID" autoComplete="off" spellCheck={false} placeholder="SB12345678" error={errors.target_customer_id?.message}
              {...form.register("target_customer_id", {
                setValueAs: (v: string) => v.trim().toUpperCase(),
                validate: (v) => customerIdField.safeParse(v).success || "A customer ID is SB followed by 8 digits.",
              })} />
          </div>
          {needsAccount && (
            <Button type="button" variant="outline" onClick={async () => (await form.trigger("target_customer_id")) && setLookupId(form.getValues("target_customer_id"))}>
              Find accounts
            </Button>
          )}
        </div>
        {needsAccount && (
          <div className="grid gap-1.5">
            <Label htmlFor="account_id">Account</Label>
            <select id="account_id" aria-invalid={errors.account_id ? true : undefined}
              className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm aria-invalid:border-destructive"
              {...form.register("account_id", { validate: (v) => !needsAccount || v !== "" || "Find the customer and choose an account." })}>
              <option value="">{customer.isFetching ? "Loading…" : customer.data ? "Choose…" : "Find the customer first"}</option>
              {customer.data?.accounts.map((a) => (
                <option key={a.id} value={a.id}>{a.masked_number} · {a.status}</option>
              ))}
            </select>
            {errors.account_id && <p role="alert" className="text-sm text-destructive">{errors.account_id.message}</p>}
            {customer.isError && <ErrorNotice error={customer.error} />}
          </div>
        )}
        {type === "cash_deposit" && (
          <TextField label="Amount (₹)" inputMode="decimal" autoComplete="off" hint="Up to ₹1,00,000.00." error={errors.amount?.message}
            {...form.register("amount", {
              setValueAs: (v: string) => v.trim(),
              validate: (v) => {
                if (type !== "cash_deposit") return true;
                if (!amountField.safeParse(v).success || compareAmounts(v, "0") === 0) return "Enter an amount like 5000 or 5000.50.";
                return compareAmounts(v, DEPOSIT_MAX) <= 0 || "At most ₹1,00,000.00.";
              },
            })} />
        )}
        <div className="grid gap-1.5">
          <Label htmlFor="reason">Reason</Label>
          <textarea id="reason" rows={2} maxLength={500} aria-invalid={errors.reason ? true : undefined}
            className="rounded-lg border border-input bg-transparent px-2 py-1 text-sm aria-invalid:border-destructive"
            {...form.register("reason", {
              validate: (v) => (!v.trim() ? "Give a reason." : textField.safeParse(v).success || "Remove special control characters."),
            })} />
          {errors.reason && <p role="alert" className="text-sm text-destructive">{errors.reason.message}</p>}
        </div>
        {error !== null && <ErrorNotice error={error} />}
        {done && <Done>Request raised. It waits for a manager.</Done>}
        <Button type="submit" disabled={isSubmitting}>{isSubmitting ? "Raising…" : "Raise request"}</Button>
      </form>
    </Section>
  );
}
