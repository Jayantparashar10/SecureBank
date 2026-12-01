import { expect, test } from "@playwright/test";

import { recordViolations } from "./helpers";

// A strict per-request CSP, no violations in the browser, /api untouched by the proxy.

function nonceOf(csp: string | undefined) {
  return csp?.match(/'nonce-([A-Za-z0-9+/=]+)'/)?.[1];
}

test("each page response carries a CSP with a fresh nonce", async ({ request }) => {
  const first = (await request.get("/")).headers()["content-security-policy"];
  const second = (await request.get("/")).headers()["content-security-policy"];

  expect(first).toContain("'strict-dynamic'");
  expect(first).toContain("frame-ancestors 'none'");
  expect(first).not.toContain("unsafe-eval");
  expect(first).not.toContain("unsafe-inline");
  expect(nonceOf(first)).toBeTruthy();
  expect(nonceOf(second)).toBeTruthy();
  expect(nonceOf(first)).not.toBe(nonceOf(second));
});

test("security headers are set and X-Powered-By is not", async ({ request }) => {
  const headers = (await request.get("/")).headers();
  expect(headers["strict-transport-security"]).toBe("max-age=63072000; includeSubDomains");
  expect(headers["x-content-type-options"]).toBe("nosniff");
  expect(headers["referrer-policy"]).toBe("no-referrer");
  expect(headers["x-frame-options"]).toBe("DENY");
  expect(headers["permissions-policy"]).toBe("camera=(), microphone=(), geolocation=()");
  expect(headers["x-powered-by"]).toBeUndefined();
});

test("the proxy leaves /api alone", async ({ request }) => {
  const csp = (await request.get("/api/health")).headers()["content-security-policy"];
  // The Go API sets its own CSP; the proxy's nonce policy must never appear on /api.
  expect(nonceOf(csp)).toBeUndefined();
});

test("pages load and navigate with no CSP violations", async ({ page }) => {
  const violations = await recordViolations(page);

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "SecureBank" })).toBeVisible();
  // Client-side navigation (RSC fetch, not-found render) must not trip the policy either.
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.waitForURL("**/login");
  await page.waitForLoadState("networkidle");

  expect(violations).toEqual([]);
});
