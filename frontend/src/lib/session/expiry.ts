import { broadcast } from "./channel";

// When the session ends, from the server's own values (never a client guess):
// /auth/me, keepalive, and the X-Session-*-Expires headers on every response.
export type Expiry = { idle: number; absolute: number }; // epoch ms

let state: Expiry | null = null;
const listeners = new Set<() => void>();

export function getExpiry(): Expiry | null {
  return state;
}

export function subscribeExpiry(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function set(next: Expiry | null) {
  state = next;
  for (const l of listeners) l();
}

// noteExpiry records a server-reported expiry. Within one session the idle
// expiry only moves forward (responses can arrive out of order); a different
// absolute expiry means a new session, which replaces the old values.
// A change from this tab is shared with the others; one from another tab is
// applied only if this tab has a session too.
export function noteExpiry(idleISO: string, absoluteISO: string, fromOtherTab = false) {
  const idle = Date.parse(idleISO);
  const absolute = Date.parse(absoluteISO);
  if (Number.isNaN(idle) || Number.isNaN(absolute)) return;
  if (fromOtherTab && state === null) return;

  if (state && state.absolute === absolute && idle <= state.idle) return;
  set({ idle, absolute });
  if (!fromOtherTab) broadcast({ type: "expiry", idle: idleISO, absolute: absoluteISO });
}

export function clearExpiry() {
  set(null);
}
