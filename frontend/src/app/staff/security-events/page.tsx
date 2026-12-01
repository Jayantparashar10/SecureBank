"use client";

import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { ApiError } from "@/lib/api/errors";
import { formatDateTime, indiaToday } from "@/lib/format";
import { type EventFilter, useSecurityEvents } from "@/lib/staff/queries";

const TYPES = ["login_failed", "login_locked", "login_refused", "login_succeeded", "access_denied", "transfer_held", "authenticator_enrolled", "ledger_mismatch"];
const NONE: EventFilter = { type: "", reason: "", from: "", to: "" };
const NAME = /^[a-z_]{0,64}$/;

// Failed sign-ins, lockouts, refused requests, fraud holds: newest first.
// Values (names, IPs, details) are shown as text.
export default function SecurityEventsPage() {
  const [filter, setFilter] = useState<EventFilter>(NONE);
  const events = useSecurityEvents(filter);
  const form = useForm<EventFilter>({ defaultValues: NONE });
  const items = events.data?.pages.flatMap((p) => p.items) ?? [];
  const fields = events.error instanceof ApiError && events.error.status === 422 ? events.error.fields : {};
  const nameRule = { setValueAs: (v: string) => v.trim(), validate: (v: string) => NAME.test(v) || "Lowercase letters and underscores, like login_failed." };

  return (
    <div className="grid gap-6">
      <h1 className="text-2xl font-semibold">Security events</h1>
      <form onSubmit={(e) => void form.handleSubmit(setFilter)(e)} noValidate className="grid gap-3 sm:grid-cols-[1fr_1fr_auto_auto_auto] sm:items-end">
        <TextField label="Type" list="event-types" placeholder="any" autoComplete="off" spellCheck={false}
          error={form.formState.errors.type?.message ?? fields.type} {...form.register("type", nameRule)} />
        <datalist id="event-types">{TYPES.map((t) => <option key={t} value={t} />)}</datalist>
        <TextField label="Reason" placeholder="e.g. not_found" autoComplete="off" spellCheck={false}
          error={form.formState.errors.reason?.message ?? fields.reason} {...form.register("reason", nameRule)} />
        <TextField label="From" type="date" max={indiaToday()} error={fields.from} {...form.register("from")} />
        <TextField label="To" type="date" max={indiaToday()} error={fields.to} {...form.register("to")} />
        <Button type="submit" variant="outline">Show</Button>
      </form>
      {events.isError && !(events.error instanceof ApiError && events.error.status === 422) ? (
        <ErrorNotice error={events.error} onRetry={() => void events.refetch()} />
      ) : !events.data ? (
        !events.isError && <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">No events match.</p>
      ) : (
        <>
          <ul aria-label="Security events" className="divide-y rounded-lg border">
            {items.map((e) => (
              <li key={e.seq} className="grid gap-0.5 p-3 text-sm">
                <p className="flex flex-wrap justify-between gap-2">
                  <span className="font-mono font-medium">{e.action}</span>
                  <span className="text-muted-foreground">{formatDateTime(e.occurred_at)}</span>
                </p>
                <p className="text-muted-foreground">
                  {e.actor ? <span className="font-mono">{e.actor}</span> : "no signed-in user"}
                  {e.actor_role && ` (${e.actor_role})`}
                  {e.ip && ` · ${e.ip}`}
                  {e.target && <> · {e.target.type}: <span className="font-mono break-all">{e.target.id}</span></>}
                </p>
                {Object.keys(e.details).length > 0 && (
                  <p className="font-mono text-xs break-all text-muted-foreground">
                    {Object.entries(e.details).map(([k, v]) => `${k}=${v}`).join("  ")}
                  </p>
                )}
              </li>
            ))}
          </ul>
          {events.hasNextPage && (
            <Button variant="outline" onClick={() => void events.fetchNextPage()} disabled={events.isFetchingNextPage}>Load more</Button>
          )}
        </>
      )}
    </div>
  );
}
