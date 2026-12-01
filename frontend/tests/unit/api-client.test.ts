import { describe, expect, it } from "vitest";

import { apiError, csrf, fakeFetch, json, loadClient, noContent } from "./helpers";

const login = { customer_id: "SB12345678", password: "correct horse battery" };

describe("CSRF token", () => {
  it("is fetched before the first write, then reused", async () => {
    const sent = fakeFetch(csrf("t1"), noContent(), noContent());
    const { api } = await loadClient();

    await api.POST("/auth/logout");
    await api.POST("/auth/session/keepalive");

    expect(sent.map((s) => `${s.method} ${s.path} ${s.csrf}`)).toEqual([
      "GET /api/auth/csrf null",
      "POST /api/auth/logout t1",
      "POST /api/auth/session/keepalive t1",
    ]);
  });

  it("is fetched once when several writes start together", async () => {
    const sent = fakeFetch(csrf("t1"), noContent(), noContent());
    const { api } = await loadClient();

    await Promise.all([api.POST("/auth/logout"), api.POST("/auth/logout")]);

    expect(sent.filter((s) => s.path === "/api/auth/csrf")).toHaveLength(1);
  });

  it("is not sent on reads", async () => {
    const sent = fakeFetch(json(200, []));
    const { api } = await loadClient();

    await api.GET("/accounts");

    expect(sent).toEqual([{ method: "GET", path: "/api/accounts", query: "", csrf: null, body: "" }]);
  });

  it("is refreshed after csrf_failed and the write retried once, with its body", async () => {
    const sent = fakeFetch(
      csrf("stale"),
      apiError(403, "csrf_failed", "Your security token is out of date."),
      csrf("fresh"),
      json(200, { next: "totp" }),
    );
    const { api, unwrap } = await loadClient();

    const data = await unwrap(api.POST("/auth/login", { body: login }));

    expect(data).toEqual({ next: "totp" });
    expect(sent.map((s) => `${s.method} ${s.path} ${s.csrf}`)).toEqual([
      "GET /api/auth/csrf null",
      "POST /api/auth/login stale",
      "GET /api/auth/csrf null",
      "POST /api/auth/login fresh",
    ]);
    expect(JSON.parse(sent[3].body)).toEqual(login);
  });

  it("is retried only once", async () => {
    const sent = fakeFetch(
      csrf("t1"),
      apiError(403, "csrf_failed", "Out of date."),
      csrf("t2"),
      apiError(403, "csrf_failed", "Out of date."),
    );
    const { api, unwrap, ApiError } = await loadClient();

    const err = await unwrap(api.POST("/auth/logout")).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 403, code: "csrf_failed" });
    expect(sent.filter((s) => s.method === "POST")).toHaveLength(2);
  });

  it("is not refreshed for other 403s", async () => {
    const sent = fakeFetch(csrf("t1"), apiError(403, "forbidden", "You don't have access to this."));
    const { api, unwrap } = await loadClient();

    await expect(unwrap(api.POST("/audit/verify"))).rejects.toMatchObject({ code: "forbidden" });
    expect(sent).toHaveLength(2);
  });
});

describe("401", () => {
  it("ends the session outside the sign-in routes", async () => {
    fakeFetch(apiError(401, "unauthenticated", "Please sign in to continue."));
    const { api, unwrap, endSession } = await loadClient();

    await expect(unwrap(api.GET("/accounts"))).rejects.toMatchObject({ status: 401 });
    expect(endSession).toHaveBeenCalledWith("expired");
  });

  it("ends the session when a keepalive is refused", async () => {
    fakeFetch(csrf("t1"), apiError(401, "unauthenticated", "Please sign in to continue."));
    const { api, endSession } = await loadClient();

    await api.POST("/auth/session/keepalive");
    expect(endSession).toHaveBeenCalledOnce();
  });

  it.each([
    ["wrong password", "/auth/login", "unauthenticated"],
    ["CAPTCHA needed", "/auth/login", "captcha_required"],
    ["wrong second factor", "/auth/login/totp", "unauthenticated"],
  ] as const)("does not end the session on a sign-in route (%s)", async (_, path, code) => {
    fakeFetch(csrf("t1"), apiError(401, code, "Invalid Customer ID or password."));
    const { api, endSession } = await loadClient();

    await api.POST(path, { body: path === "/auth/login" ? login : { code: "123456" } });
    expect(endSession).not.toHaveBeenCalled();
  });

  it("does not end the session when /auth/me finds none", async () => {
    fakeFetch(apiError(401, "unauthenticated", "Please sign in to continue."));
    const { api, endSession } = await loadClient();

    await api.GET("/auth/me");
    expect(endSession).not.toHaveBeenCalled();
  });
});

describe("ApiError", () => {
  it("carries the envelope, the request ID and Retry-After", async () => {
    fakeFetch(json(429, { error: { code: "rate_limited", message: "Too many attempts." }, request_id: "abc" }, { "Retry-After": "42" }));
    const { api, unwrap } = await loadClient();

    await expect(unwrap(api.GET("/payees"))).rejects.toMatchObject({
      status: 429,
      code: "rate_limited",
      message: "Too many attempts.",
      requestId: "abc",
      retryAfter: 42,
      fields: {},
    });
  });

  it("keeps 422 field messages", async () => {
    fakeFetch(apiError(422, "validation_failed", "Some fields are invalid.", { fields: { amount: "Too much." } }));
    const { api, unwrap } = await loadClient();

    await expect(unwrap(api.GET("/payees"))).rejects.toMatchObject({ fields: { amount: "Too much." } });
  });

  it("never exposes a body that isn't the envelope", async () => {
    fakeFetch(new Response("<html>stack trace at main.go:42</html>", { status: 502, headers: { "X-Request-ID": "gw-1" } }));
    const { api, unwrap } = await loadClient();

    const err = await unwrap(api.GET("/payees")).catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 502, code: "internal", message: "Something went wrong. Please try again.", requestId: "gw-1" });
    expect(String((err as Error).message)).not.toContain("main.go");
  });

  it("reports a network failure as status 0", async () => {
    fakeFetch(); // no response queued: fetch rejects
    const { api, unwrap } = await loadClient();

    await expect(unwrap(api.GET("/payees"))).rejects.toMatchObject({ status: 0, code: "network" });
  });
});

describe("session expiry headers", () => {
  it("update the session timer from any response", async () => {
    const idle = "2030-01-01T10:05:00Z";
    const absolute = "2030-01-01T10:30:00Z";
    fakeFetch(json(200, [], { "X-Session-Idle-Expires": idle, "X-Session-Absolute-Expires": absolute }));
    const { api } = await loadClient();
    const expiry = await import("@/lib/session/expiry"); // the client's own instance

    await api.GET("/payees");

    expect(expiry.getExpiry()).toEqual({ idle: Date.parse(idle), absolute: Date.parse(absolute) });
  });

  it("are optional (anonymous and pre-2FA sessions get none)", async () => {
    fakeFetch(json(200, []));
    const { api } = await loadClient();
    const expiry = await import("@/lib/session/expiry");

    await api.GET("/payees");

    expect(expiry.getExpiry()).toBeNull();
  });
});
