"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";

import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import { formatCountdown, formatTime } from "@/lib/format";
import { getExpiry, noteExpiry, subscribeExpiry } from "@/lib/session/expiry";
import { signOut } from "@/lib/session/sign-out";
import { useNow } from "@/lib/use-now";

export const IDLE_WARNING_MS = 60_000; // warn 60 s before the 5-minute idle expiry
export const ABSOLUTE_WARNING_MS = 120_000; // warn 2 minutes before the 30-minute limit

// SessionTimer follows the server's expiry times: a "Stay signed in" dialog
// 60 s before the idle expiry, a notice 2 minutes before the absolute limit
// (which can't be extended), and sign-out at zero.
export function SessionTimer() {
  const expiry = useSyncExternalStore(subscribeExpiry, getExpiry, () => null);
  const now = useNow();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const timedOut = useRef(false);
  const stayButton = useRef<HTMLButtonElement>(null);

  const idleLeft = expiry ? expiry.idle - now : Infinity;
  const absoluteLeft = expiry ? expiry.absolute - now : Infinity;
  const expired = idleLeft <= 0 || absoluteLeft <= 0;

  useEffect(() => {
    if (expired && !timedOut.current) {
      timedOut.current = true;
      void signOut("timeout");
    }
  }, [expired]);

  if (!expiry || expired) return null;

  // In the last minutes the idle expiry is capped at the absolute one; then
  // only the absolute notice applies, since staying can't help.
  const capped = expiry.idle >= expiry.absolute;
  const warnIdle = !capped && idleLeft <= IDLE_WARNING_MS;
  const warnAbsolute = absoluteLeft <= ABSOLUTE_WARNING_MS;

  async function stay() {
    setBusy(true);
    setError(null);
    try {
      const k = await unwrap(api.POST("/auth/session/keepalive"));
      noteExpiry(k.idle_expires_at, k.absolute_expires_at);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function leave() {
    setBusy(true);
    setError(null);
    try {
      await signOut();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  return (
    <>
      {warnAbsolute && (
        <div role="status" className="border-b bg-muted px-4 py-2 text-center text-sm">
          For your security, this session ends at {formatTime(expiry.absolute)} and can&apos;t be extended. Save
          your work and sign in again.{" "}
          <span aria-hidden="true" className="tabular-nums">
            ({formatCountdown(absoluteLeft)} left)
          </span>
        </div>
      )}
      <AlertDialog open={warnIdle}>
        {/* Focus the safe choice, so Enter keeps the user signed in. */}
        <AlertDialogContent
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            stayButton.current?.focus();
          }}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>Are you still there?</AlertDialogTitle>
            <AlertDialogDescription>
              For your security, you&apos;ll be signed out in{" "}
              <span className="tabular-nums">{formatCountdown(idleLeft)}</span>.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {error !== null && <ErrorNotice error={error} />}
          <AlertDialogFooter>
            <Button variant="outline" onClick={leave} disabled={busy}>
              Sign out
            </Button>
            <Button ref={stayButton} onClick={stay} disabled={busy}>
              Stay signed in
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
