"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { AddPayeeDialog, type PendingPayee } from "@/components/bank/AddPayeeDialog";
import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StatusBadge } from "@/components/bank/StatusBadge";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import { formatCountdown } from "@/lib/format";
import { type Payee, usePayees } from "@/lib/payees/queries";
import { useNow } from "@/lib/use-now";

export default function PayeesPage() {
  const payees = usePayees();
  const now = useNow();
  const [adding, setAdding] = useState<{ pending: PendingPayee | null } | null>(null);
  const [removing, setRemoving] = useState<Payee | null>(null);

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">Payees</h1>
        <Button onClick={() => setAdding({ pending: null })}>Add payee</Button>
      </div>
      <p className="text-sm text-muted-foreground">
        A new payee is confirmed with a code we email you, then can be paid after a 10-minute wait.
      </p>

      {payees.isError ? (
        <ErrorNotice error={payees.error} onRetry={() => void payees.refetch()} />
      ) : !payees.data ? (
        <p role="status" className="text-sm text-muted-foreground">
          Loading…
        </p>
      ) : payees.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">You haven&apos;t added any payees yet.</p>
      ) : (
        <ul aria-label="Your payees" className="divide-y rounded-lg border">
          {payees.data.map((p) => (
            <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 p-3 text-sm">
              <div className="grid min-w-0 gap-0.5">
                <p className="truncate font-medium">{p.nickname}</p>
                <p className="text-muted-foreground">
                  {p.display_name_masked} · <span className="font-mono">{p.masked_number}</span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <PayeeState payee={p} now={now} />
                {p.status === "pending_otp" && (
                  <Button size="sm" onClick={() => setAdding({ pending: { id: p.id, nickname: p.nickname } })}>
                    Confirm
                  </Button>
                )}
                <Button size="sm" variant="outline" onClick={() => setRemoving(p)}>
                  Remove
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <AddPayeeDialog
        open={adding !== null}
        pending={adding?.pending}
        onOpenChange={(open) => !open && setAdding(null)}
      />
      <RemovePayeeDialog payee={removing} onClose={() => setRemoving(null)} />
    </div>
  );
}

// The status pill; a cooling payee counts down to active_at. "Active" itself
// comes from the server (the list is re-read when the wait is over).
function PayeeState({ payee: p, now }: { payee: Payee; now: number }) {
  if (p.status === "cooling" && p.active_at) {
    return (
      <span className="inline-flex rounded-full border border-amber-500/40 px-2 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-400">
        Can be paid in {formatCountdown(Date.parse(p.active_at) - now)}
      </span>
    );
  }
  if (p.status === "pending_otp") {
    return (
      <span className="inline-flex rounded-full border px-2 py-0.5 text-xs font-medium text-muted-foreground">
        Not confirmed
      </span>
    );
  }
  return <StatusBadge status={p.status} />;
}

function RemovePayeeDialog({ payee, onClose }: { payee: Payee | null; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function remove() {
    if (!payee) return;
    setError(null);
    setBusy(true);
    try {
      await unwrap(api.DELETE("/payees/{payee_id}", { params: { path: { payee_id: payee.id } } }));
      await queryClient.invalidateQueries({ queryKey: ["payees"] });
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AlertDialog
      open={payee !== null}
      onOpenChange={(open) => {
        if (!open) {
          setError(null);
          onClose();
        }
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Remove {payee?.nickname}?</AlertDialogTitle>
          <AlertDialogDescription>
            You won&apos;t be able to send them money until you add them again, which needs a new code and another
            10-minute wait.
          </AlertDialogDescription>
        </AlertDialogHeader>
        {error !== null && <ErrorNotice error={error} />}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Keep</AlertDialogCancel>
          <Button variant="destructive" onClick={() => void remove()} disabled={busy}>
            {busy ? "Removing…" : "Remove"}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
