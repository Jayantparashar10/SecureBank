import type { useRouter } from "next/navigation";

import { resetCsrf } from "@/lib/api/csrf";
import type { components } from "@/lib/api/schema";

import { homeFor } from "./access";
import { fetchSession } from "./session";

type SecondFactor = components["schemas"]["SecondFactorResponse"];

// The sign-in in progress between /login and /login/verify, in memory only
// (never storage or the URL). A reload loses it: the user starts again.
export type PendingSignIn = { next: "totp" } | { next: "totp_enroll"; challengeId: string };

let pending: PendingSignIn | null = null;

export function setPendingSignIn(p: PendingSignIn | null) {
  pending = p;
}

export function pendingSignIn(): PendingSignIn | null {
  return pending;
}

// What the finished sign-in reported, shown once by AppShell: whether this
// device is new. (The previous sign-in comes from GET /auth/me.)
export type SignInNotice = { newDevice: boolean };

let notice: SignInNotice | null = null;

export function signInNotice(): SignInNotice | null {
  return notice;
}

export function clearSignInNotice() {
  notice = null;
}

// finishSignIn runs after the step that completed a sign-in: the server has
// rotated the CSRF token, so drop ours, then go where the session belongs
// (customer → /dashboard, staff → /staff or /audit, unfinished onboarding → its step).
export async function finishSignIn(router: ReturnType<typeof useRouter>, done?: SecondFactor) {
  pending = null;
  notice = done ? { newDevice: done.new_device } : null;
  resetCsrf();
  const me = await fetchSession();
  router.replace(homeFor(me));
}
