import { vi } from "vitest";

// A fake fetch that answers from a queue and records what was sent.
export type Sent = { method: string; path: string; query: string; csrf: string | null; body: string; idempotencyKey?: string | null };

export function fakeFetch(...responses: Response[]) {
  const sent: Sent[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    sent.push({
      method: req.method,
      path: new URL(req.url).pathname,
      query: new URL(req.url).search,
      csrf: req.headers.get("X-CSRF-Token"),
      body: req.body ? await req.text() : "",
    });
    const next = responses.shift();
    if (!next) throw new Error(`unexpected request ${req.method} ${req.url}`);
    return next;
  });
  vi.stubGlobal("fetch", fn);
  return sent;
}

export function json(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

export function apiError(status: number, code: string, message: string, extra: Record<string, unknown> = {}) {
  return json(status, { error: { code, message, ...extra }, request_id: "req-1" }, { "X-Request-ID": "req-1" });
}

export const csrf = (token: string) => json(200, { csrf_token: token });
export const noContent = () => new Response(null, { status: 204 });

// Loads the client fresh (its token cache and fetch are per module instance),
// with endSession replaced by a spy.
export async function loadClient() {
  vi.resetModules();
  const endSession = vi.fn();
  vi.doMock("@/lib/session/end-session", () => ({ endSession }));
  const client = await import("@/lib/api/client");
  const errors = await import("@/lib/api/errors");
  return { ...client, ...errors, endSession };
}

type Me = import("@/lib/api/schema").components["schemas"]["Me"];

// A GET /auth/me body: a fully signed-in customer unless overridden.
export function me(over: Partial<Me> & { role?: Me["user"]["role"] } = {}): Me {
  const { role = "customer", ...rest } = over;
  const now = Date.now();
  return {
    user: { customer_id: "SB12345678", full_name: "Asha Rao", role, status: "active" },
    auth_level: "full",
    onboarding_step: null,
    previous_login: null,
    idle_expires_at: new Date(now + 5 * 60_000).toISOString(),
    absolute_expires_at: new Date(now + 30 * 60_000).toISOString(),
    ...rest,
  };
}

// Renders a page with a fresh module graph (so the API client picks up the
// fake fetch installed before) inside its query client. `setup` runs in the
// same graph before rendering.
export async function renderPage(load: () => Promise<{ default: React.ComponentType }>, setup?: () => Promise<void>) {
  vi.resetModules();
  await setup?.();
  const { default: Page } = await load();
  const { getQueryClient } = await import("@/lib/api/query-client");
  const { QueryClientProvider } = await import("@tanstack/react-query");
  const { render } = await import("@testing-library/react");
  const { createElement } = await import("react");
  const client = getQueryClient();
  render(createElement(QueryClientProvider, { client }, createElement(Page)));
  return client;
}

// Everything the query client holds, as text: to check secrets never enter it.
export function cacheText(client: import("@tanstack/react-query").QueryClient) {
  const queries = client.getQueryCache().getAll().map((q) => q.state);
  const mutations = client.getMutationCache().getAll().map((m) => m.state);
  return JSON.stringify({ queries, mutations });
}

// routeFetch answers by "METHOD /path" (for pages whose queries run in
// parallel, in no fixed order); each route's responses are used in turn, the
// last one repeating. Records what was sent, like fakeFetch.
export function routeFetch(routes: Record<string, Response | Response[]>) {
  const sent: Sent[] = [];
  const queues = Object.fromEntries(Object.entries(routes).map(([k, v]) => [k, Array.isArray(v) ? [...v] : [v]]));
  vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    sent.push({
      method: req.method,
      path: url.pathname,
      query: url.search,
      csrf: req.headers.get("X-CSRF-Token"),
      body: req.body ? await req.text() : "",
      idempotencyKey: req.headers.get("Idempotency-Key"),
    });
    const queue = queues[`${req.method} ${url.pathname}`];
    if (!queue) throw new Error(`unexpected request ${req.method} ${url.pathname}`);
    return (queue.length > 1 ? queue.shift()! : queue[0]).clone();
  });
  return sent;
}
