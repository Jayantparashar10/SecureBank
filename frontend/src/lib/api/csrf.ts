// The CSRF token for the current session. Kept in memory only.
// The API rotates it at every sign-in step and at logout, so callers run
// resetCsrf() after those (and after any 401).

let token: Promise<string> | null = null;

async function fetchToken(): Promise<string> {
  const res = await fetch("/api/auth/csrf", { credentials: "same-origin", cache: "no-store" });
  if (!res.ok) throw new Error("Could not start a secure session");
  return ((await res.json()) as { csrf_token: string }).csrf_token;
}

// One request even when several writes start at once: the first GET /auth/csrf
// may create the session, and a second, parallel one would race it.
export function getCsrf(): Promise<string> {
  token ??= fetchToken().catch((err: unknown) => {
    token = null;
    throw err;
  });
  return token;
}

export function resetCsrf() {
  token = null;
}
