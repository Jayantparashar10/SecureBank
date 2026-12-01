"use client";

import { AuthenticatorSetup } from "@/components/bank/AuthenticatorSetup";
import { refreshSession } from "@/lib/session/session";

// The authenticator step of onboarding. After "Continue" (or if another tab already finished
// this step), re-reading the session lets the guard move to the PIN step.
export default function AuthenticatorPage() {
  const next = () => void refreshSession();
  return <AuthenticatorSetup step={2} onDone={next} onConflict={next} />;
}
