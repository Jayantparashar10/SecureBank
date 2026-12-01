import { cn } from "cn";

const TONES: Record<string, string> = {
  active: "border-emerald-600/30 text-emerald-700 dark:text-emerald-400",
  completed: "border-emerald-600/30 text-emerald-700 dark:text-emerald-400",
  held: "border-amber-500/40 text-amber-700 dark:text-amber-400",
  frozen: "border-sky-600/30 text-sky-700 dark:text-sky-400",
  failed: "border-destructive/40 text-destructive",
  rejected: "border-destructive/40 text-destructive",
  closed: "border-border text-muted-foreground",
  cancelled: "border-border text-muted-foreground",
  expired: "border-border text-muted-foreground",
  awaiting_pin: "border-border text-muted-foreground",
  awaiting_otp: "border-border text-muted-foreground",
};

const LABELS: Record<string, string> = { held: "Under review", awaiting_pin: "Not finished", awaiting_otp: "Not finished" };

// A status word as a small pill (account and transaction states).
export function StatusBadge({ status }: { status: string }) {
  return (
    <span className={cn("inline-flex rounded-full border px-2 py-0.5 text-xs font-medium capitalize", TONES[status])}>
      {LABELS[status] ?? status}
    </span>
  );
}
