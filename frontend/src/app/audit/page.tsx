"use client";

import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { formatDateTime, indiaToday } from "@/lib/format";
import { type AuditFilter, useAuditLog } from "@/lib/audit/queries";

type Verification = components["schemas"]["AuditVerification"];

const NONE: AuditFilter = { action: "", from: "", to: "" };
const NAME = /^[a-z_]{0,64}$/;
const count = new Intl.NumberFormat("en-IN");

// The auditor's view: the whole log with filters, and the hash-chain check.
export default function AuditLogPage() {
  const [filter, setFilter] = useState<AuditFilter>(NONE);
  const log = useAuditLog(filter);
  const form = useForm<AuditFilter>({ defaultValues: NONE });
  const items = log.data?.pages.flatMap((p) => p.items) ?? [];
  const bad = log.error instanceof ApiError && log.error.status === 422;
  const fields = bad ? (log.error as ApiError).fields : {};

  return (
    <div className="grid min-w-0 gap-6">
      <h1 className="text-2xl font-semibold">Audit log</h1>
      <VerifyChain />
      <form onSubmit={(e) => void form.handleSubmit(setFilter)(e)} noValidate aria-label="Filter the audit log" className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end">
        <TextField label="Action" placeholder="any, e.g. transfer_completed" autoComplete="off" spellCheck={false}
          error={form.formState.errors.action?.message ?? fields.action}
          {...form.register("action", { setValueAs: (v: string) => v.trim(), validate: (v) => NAME.test(v) || "Lowercase letters and underscores, like login_failed." })} />
        <TextField label="From" type="date" max={indiaToday()} error={fields.from} {...form.register("from")} />
        <TextField label="To" type="date" max={indiaToday()} error={fields.to} {...form.register("to")} />
        <Button type="submit" variant="outline">Show</Button>
      </form>
      {log.isError && !bad ? (
        <ErrorNotice error={log.error} onRetry={() => void log.refetch()} />
      ) : !log.data ? (
        !log.isError && <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">No entries match.</p>
      ) : (
        <>
          <div className="overflow-x-auto rounded-lg border" role="region" aria-label="Audit entries" tabIndex={0}>
            <table className="w-full min-w-[56rem] text-left text-sm">
              <thead className="bg-muted/50 text-muted-foreground">
                <tr>
                  <th scope="col" className="p-2 font-medium">#</th>
                  <th scope="col" className="p-2 font-medium">Time (IST)</th>
                  <th scope="col" className="p-2 font-medium">Actor</th>
                  <th scope="col" className="p-2 font-medium">Category</th>
                  <th scope="col" className="p-2 font-medium">Action</th>
                  <th scope="col" className="p-2 font-medium">Target</th>
                  <th scope="col" className="p-2 font-medium">IP</th>
                  <th scope="col" className="p-2 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {items.map((e) => (
                  <tr key={e.seq} className="align-top">
                    <td className="p-2 font-mono tabular-nums">{e.seq}</td>
                    <td className="p-2 whitespace-nowrap">{formatDateTime(e.occurred_at)}</td>
                    <td className="p-2">
                      {e.actor ? <span className="font-mono">{e.actor}</span> : "—"}
                      {e.actor_role && <span className="block text-xs text-muted-foreground">{e.actor_role}</span>}
                    </td>
                    <td className="p-2">{e.category}</td>
                    <td className="p-2 font-mono">{e.action}</td>
                    <td className="p-2 break-all">{e.target ? <>{e.target.type}: <span className="font-mono">{e.target.id}</span></> : "—"}</td>
                    <td className="p-2 font-mono">{e.ip ?? "—"}</td>
                    <td className="p-2 font-mono text-xs break-all">{Object.entries(e.details).map(([k, v]) => `${k}=${v}`).join("  ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {log.hasNextPage && (
            <Button variant="outline" onClick={() => void log.fetchNextPage()} disabled={log.isFetchingNextPage}>
              {log.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          )}
        </>
      )}
    </div>
  );
}

function VerifyChain() {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Verification | null>(null);
  const [error, setError] = useState<unknown>(null);

  async function verify() {
    setBusy(true);
    setResult(null);
    setError(null);
    try {
      setResult(await unwrap(api.POST("/audit/verify")));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="verify-heading" className="grid gap-3 rounded-lg border p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="grid gap-0.5">
          <h2 id="verify-heading" className="font-medium">Hash chain</h2>
          <p className="text-sm text-muted-foreground">Recomputes every entry&apos;s hash from the first one and checks each links to the one before.</p>
        </div>
        <Button onClick={() => void verify()} disabled={busy}>{busy ? "Checking…" : "Verify chain"}</Button>
      </div>
      <div aria-live="polite">
        {result &&
          (result.valid ? (
            <p className="rounded-lg border border-emerald-600/40 px-3 py-2 text-sm font-medium">Chain intact — {count.format(result.checked)} entries checked</p>
          ) : (
            <div className="grid gap-1 rounded-lg border border-destructive/50 px-3 py-2 text-sm">
              <p className="font-medium text-destructive">Broken at entry #{result.broken_at_seq}</p>
              <p className="text-muted-foreground">
                That entry or the one before it was changed or removed after it was written. Entries after it can&apos;t be trusted until it is explained.
              </p>
            </div>
          ))}
      </div>
      {error !== null && <ErrorNotice error={error} />}
    </section>
  );
}
