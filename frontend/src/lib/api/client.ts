import createClient, { type Middleware } from "openapi-fetch";

import { endSession } from "@/lib/session/end-session";
import { noteExpiry } from "@/lib/session/expiry";

import { getCsrf, resetCsrf } from "./csrf";
import type { paths } from "./schema";

export { resetCsrf };

// Copies of in-flight writes, so a stale-token 403 can be sent again once.
const pending = new Map<string, Request>();

// On the sign-in routes a 401 means "wrong credentials" or "not signed in yet"
// (contract: "401 is not always signed out"); elsewhere the session has ended.
function endsSession(schemaPath: string): boolean {
  return !schemaPath.startsWith("/auth/") || schemaPath === "/auth/session/keepalive";
}

async function errorCode(response: Response): Promise<string | undefined> {
  try {
    return ((await response.clone().json()) as { error?: { code?: string } }).error?.code;
  } catch {
    return undefined;
  }
}

const middleware: Middleware = {
  async onRequest({ request, id }) {
    if (request.method === "GET" || request.method === "HEAD") return request;
    request.headers.set("X-CSRF-Token", await getCsrf());
    pending.set(id, request.clone());
    return request;
  },
  async onResponse({ response, schemaPath, id }) {
    const copy = pending.get(id);
    pending.delete(id);
    // Every request extends the session; the server says until when.
    const idle = response.headers.get("X-Session-Idle-Expires");
    const absolute = response.headers.get("X-Session-Absolute-Expires");
    if (idle && absolute) noteExpiry(idle, absolute);
    if (response.status === 401 && endsSession(schemaPath)) endSession("expired");
    if (copy && response.status === 403 && (await errorCode(response)) === "csrf_failed") {
      // The token rotated (or the session was new): fetch a fresh one and retry once.
      resetCsrf();
      copy.headers.set("X-CSRF-Token", await getCsrf());
      return fetch(copy);
    }
    return response;
  },
  onError({ id }) {
    pending.delete(id);
  },
};

// The one API client: same origin, relative /api, no caching.
// Components reach it through TanStack Query hooks, never through fetch.
export const api = createClient<paths>({
  baseUrl: "/api",
  credentials: "same-origin",
  cache: "no-store",
});
api.use(middleware);
