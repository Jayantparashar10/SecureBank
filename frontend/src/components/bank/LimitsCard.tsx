"use client";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { useLimits } from "@/lib/accounts/queries";
import { formatAmount } from "@/lib/money";

// Today's transfer limits. Every number, the percentage included, comes from
// GET /limits: the browser does no arithmetic on money.
export function LimitsCard() {
  const limits = useLimits();
  if (limits.isError) return <ErrorNotice error={limits.error} onRetry={() => void limits.refetch()} />;
  const l = limits.data;
  return (
    <section aria-labelledby="limits-heading" className="grid gap-3 rounded-lg border p-4">
      <h2 id="limits-heading" className="font-medium">
        Today&apos;s transfer limits
      </h2>
      {!l ? (
        <p role="status" className="text-sm text-muted-foreground">
          Loading…
        </p>
      ) : (
        <>
          <div className="grid gap-1.5">
            <p className="text-sm">
              {formatAmount(l.used_today)} of {formatAmount(l.daily)} used today
            </p>
            <progress
              aria-label="Daily limit used"
              value={l.daily_used_percent}
              max={100}
              className="h-2 w-full overflow-hidden rounded-full [&::-moz-progress-bar]:bg-primary [&::-webkit-progress-bar]:bg-muted [&::-webkit-progress-value]:bg-primary"
            />
          </div>
          <ul className="grid gap-0.5 text-sm text-muted-foreground">
            <li>{formatAmount(l.daily_remaining)} left today (resets at midnight India time)</li>
            <li>
              {l.transfers_this_hour} of {l.hourly_max} transfers in the last hour
            </li>
            <li>Up to {formatAmount(l.per_transfer)} per transfer</li>
          </ul>
        </>
      )}
    </section>
  );
}
