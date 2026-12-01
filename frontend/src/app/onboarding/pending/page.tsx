"use client";

import { useEffect, useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StepHeading } from "@/components/bank/StepHeading";
import { Button } from "@/components/ui/button";
import { useOnboardingStatus } from "@/lib/onboarding/status";
import { refreshSession, useSession } from "@/lib/session/session";
import { signOut } from "@/lib/session/sign-out";

export default function PendingPage() {
  const status = useOnboardingStatus({ poll: true });
  const { data: me } = useSession();
  const [leaving, setLeaving] = useState(false);
  const step = status.data?.step;

  // Rejected: the step is back to `kyc`, and the guard moves to the upload page,
  // which shows the reason.
  useEffect(() => {
    if (step && step !== "kyc_pending" && step !== "done") void refreshSession();
  }, [step]);

  if (step === "done") {
    // The session stays at onboarding after approval: the customer signs in
    // again to reach the bank screens.
    return (
      <div className="mx-auto grid max-w-md gap-6">
        <StepHeading step={5} title="Your account is open" />
        <div role="status" className="grid gap-2 rounded-lg border p-4 text-sm">
          <p>Your document was approved and ₹10,000.00 of virtual money is waiting in your savings account.</p>
          {me?.user.customer_id && (
            <p>
              Sign in with your customer ID <span className="font-mono font-semibold">{me.user.customer_id}</span>{" "}
              to start banking.
            </p>
          )}
        </div>
        <Button
          disabled={leaving}
          onClick={() => {
            setLeaving(true);
            void signOut("approved");
          }}
        >
          Sign in
        </Button>
      </div>
    );
  }

  return (
    <div className="mx-auto grid max-w-md gap-6">
      <StepHeading step={5} title="Verification pending" />
      <div role="status" className="grid gap-2 rounded-lg border p-4 text-sm">
        <p>Thanks. Our staff are reviewing your document. We&apos;ll email you when it&apos;s done.</p>
        <p className="text-muted-foreground">This page checks for news every 30 seconds.</p>
      </div>
      {status.isError && <ErrorNotice error={status.error} onRetry={() => void status.refetch()} />}
    </div>
  );
}
