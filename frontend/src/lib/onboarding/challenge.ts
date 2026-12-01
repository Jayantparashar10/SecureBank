// The email challenge from sign-up, handed from /register to
// /onboarding/verify-email in memory only. A reload, or resuming onboarding by
// signing in, loses it; the page then offers a new code.
// Sign-out reloads the page, which drops it too.
export type SentChallenge = { id: string; sentAt: number };

let sent: SentChallenge | null = null;

export function rememberChallenge(id: string) {
  sent = { id, sentAt: Date.now() };
}

export function sentChallenge(): SentChallenge | null {
  return sent;
}
