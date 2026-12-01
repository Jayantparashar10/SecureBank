import { expect, test } from "@playwright/test";

import { formatAmount } from "../../src/lib/money";
import { recordViolations, seededCustomer, signInSeeded, sql, STACK } from "./helpers";

// Balances match the API to the paisa; another customer's
// account ID in the URL shows the not-found state. Real stack (E2E_STACK=1)
// with the seeded dev database. The sign-in goes through re-enrolment (the
// totp_enroll path), since seeded customers have no authenticator.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

test("dashboard and account pages match the API", async ({ page }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);
  const c = seededCustomer();

  // Sign in → email code → new authenticator → recovery codes → dashboard.
  await signInSeeded(page, c);
  await expect(page.getByText(/Last sign-in:|first sign-in/)).toBeVisible();

  // Balances: exactly the API's strings, formatted.
  const accounts = (await (await page.request.get("/api/accounts")).json()) as { id: string; balance: string }[];
  for (const a of accounts) {
    await expect(page.locator(`a[href="/accounts/${a.id}"]`).first().getByTestId("balance")).toHaveText(formatAmount(a.balance));
  }
  const limits = await (await page.request.get("/api/limits")).json();
  await expect(page.getByText(`${formatAmount(limits.used_today)} of ${formatAmount(limits.daily)} used today`)).toBeVisible();
  await expect(page.getByRole("progressbar", { name: "Daily limit used" })).toHaveAttribute("value", String(limits.daily_used_percent));

  // Account page: full number and the same balance.
  await page.locator(`a[href="/accounts/${c.accountId}"]`).first().click();
  await page.waitForURL(`**/accounts/${c.accountId}`);
  const detail = await (await page.request.get(`/api/accounts/${c.accountId}`)).json();
  await expect(page.getByTestId("balance")).toHaveText(formatAmount(detail.balance));
  await expect(page.getByText(detail.account_number.replace(/(\d{4})(?=\d)/g, "$1 "))).toBeVisible();

  // Pages of 20 (the seeded history is longer): "Load more" appends the next.
  const items = page.getByRole("main").locator("ul.divide-y > li");
  await expect(items.first()).toBeVisible();
  if (await page.getByRole("button", { name: "Load more" }).isVisible()) {
    const before = await items.count();
    await page.getByRole("button", { name: "Load more" }).click();
    await expect.poll(() => items.count()).toBeGreaterThan(before);
  }

  // The CSV statement downloads as an attachment.
  const csv = await page.request.get((await page.getByRole("link", { name: "Download CSV statement" }).getAttribute("href"))!);
  expect(csv.status()).toBe(200);
  expect(csv.headers()["content-type"]).toContain("text/csv");
  expect(csv.headers()["content-disposition"]).toContain("attachment");

  // Another customer's account, and a made-up ID: not found.
  const [[other]] = sql(`SELECT id FROM accounts WHERE user_id <> :'id' AND type = 'savings' LIMIT 1`, { id: c.userId });
  for (const id of [other, "00000000-0000-4000-8000-000000000000", "not-an-id"]) {
    await page.goto(`/accounts/${id}`);
    await expect(page.getByRole("heading", { name: "Account not found" })).toBeVisible();
  }

  expect(violations).toEqual([]);
});
