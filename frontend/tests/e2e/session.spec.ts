import { expect, test } from "@playwright/test";

import { mockApi, recordViolations } from "./helpers";

// Route guards, role-aware navigation, the session timer and cross-tab
// sign-out, in a real browser. The API is mocked (see helpers.ts); the real
// session rules are the Go API's and are tested there.

test("signing out in one tab signs out the others", async ({ context }) => {
  await mockApi(context, { role: "customer" });
  const [a, b] = [await context.newPage(), await context.newPage()];
  for (const page of [a, b]) {
    await page.goto("/dashboard");
    await expect(page.getByRole("heading", { name: "Hello, Asha" })).toBeVisible();
  }

  await a.getByRole("button", { name: "Sign out" }).click();

  for (const page of [a, b]) {
    await page.waitForURL("**/login?reason=signed-out");
    await expect(page.getByRole("status")).toHaveText("You have signed out.");
  }
});

test("without a session, protected pages send you to sign in", async ({ context, page }) => {
  await mockApi(context, null);
  await page.goto("/dashboard");
  await page.waitForURL("**/login");
});

test("a customer opening a staff page is sent to the dashboard", async ({ context, page }) => {
  await mockApi(context, { role: "customer" });
  await page.goto("/staff");
  await page.waitForURL("**/dashboard");
});

test("an onboarding customer is kept to the current step", async ({ context, page }) => {
  await mockApi(context, { level: "onboarding", step: "pin_setup" });
  await page.goto("/dashboard");
  await page.waitForURL("**/onboarding/pin");
});

test("navigation follows the role", async ({ context, page }) => {
  await mockApi(context, { role: "support" });
  await page.goto("/staff");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "KYC" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
  await expect(nav.getByRole("link", { name: "Held transfers" })).toHaveCount(0);
  await expect(nav.getByRole("link", { name: "Dashboard" })).toHaveCount(0);
});

test("managers see held transfers", async ({ context, page }) => {
  await mockApi(context, { role: "manager" });
  await page.goto("/staff");
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Held transfers" })).toBeVisible();
});

test("the idle warning works under the strict CSP, and 'Stay signed in' extends the session", async ({ context, page }) => {
  const violations = await recordViolations(page);
  await mockApi(context, { role: "customer", idleInMs: 63_000 });
  await page.goto("/dashboard");

  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible({ timeout: 10_000 });
  await expect(dialog).toContainText("Are you still there?");
  await expect(dialog.getByRole("button", { name: "Stay signed in" })).toBeFocused();

  await dialog.getByRole("button", { name: "Stay signed in" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { name: "Hello, Asha" })).toBeVisible();

  expect(violations).toEqual([]);
});

test("the session times out in every tab", async ({ context }) => {
  await mockApi(context, { role: "customer", idleInMs: 4_000 });
  const [a, b] = [await context.newPage(), await context.newPage()];
  await a.goto("/dashboard");
  await b.goto("/dashboard");

  await a.waitForURL("**/login?reason=*", { timeout: 15_000 });
  await b.waitForURL("**/login?reason=*", { timeout: 15_000 });
  await expect(a.getByRole("status")).toContainText("signed out because the session was inactive");
});
