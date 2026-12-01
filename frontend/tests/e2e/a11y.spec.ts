import { expect, test, type Page } from "@playwright/test";

import { recordViolations, scrollsSideways, seededCustomer, seededStaff, seriousA11yIssues, signInSeeded, signUp, STACK } from "./helpers";

// Axe reports no serious issues on every screen at 360 px wide (the narrowest
// supported phone), and no page scrolls sideways. Real stack, seeded dev database.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");
test.use({ viewport: { width: 360, height: 780 } });

// check waits for the page's data, then collects what's wrong with it.
async function check(page: Page, path: string, problems: string[]) {
  if (path) await page.goto(path);
  await expect(page.getByRole("heading").first()).toBeVisible(); // (an open dialog hides the page's h1)
  await expect(page.getByText(/^Loading/)).toHaveCount(0);
  const where = path || page.url();
  if (await scrollsSideways(page)) problems.push(`${where}: scrolls sideways at 360 px`);
  for (const issue of await seriousA11yIssues(page)) problems.push(`${where}: ${issue}`);
}

test("public pages", async ({ page }) => {
  const violations = await recordViolations(page);
  const problems: string[] = [];
  for (const path of ["/", "/login", "/login?reason=timeout", "/register", "/no-such-page"]) await check(page, path, problems);
  expect(problems).toEqual([]);
  expect(violations).toEqual([]);
});

test("onboarding pages", async ({ page }) => {
  test.setTimeout(90_000);
  const problems: string[] = [];
  await signUp(page); // through verify-email and the authenticator, at 360 px
  await check(page, "", problems); // the PIN step
  expect(problems).toEqual([]);
});

test("customer pages and dialogs", async ({ page }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);
  const problems: string[] = [];
  const c = seededCustomer();
  await signInSeeded(page, c);
  for (const path of ["/dashboard", `/accounts/${c.accountId}`, "/payees", "/transfer", "/notifications", "/settings/security", "/settings/sessions"]) {
    await check(page, path, problems);
  }
  await page.goto("/payees");
  await page.getByRole("button", { name: "Add payee" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  // Scan after the opening animation: mid-fade, everything is partly transparent.
  await page.getByRole("dialog").evaluate((el) => Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished)));
  await check(page, "", problems);
  expect(problems).toEqual([]);
  expect(violations).toEqual([]);
});

test("staff and auditor pages", async ({ page, browser }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);
  const problems: string[] = [];
  await signInSeeded(page, seededStaff("manager"), "/staff");
  for (const path of ["/staff", "/staff/kyc", "/staff/customers", "/staff/requests", "/staff/held-transfers", "/staff/security-events"]) {
    await check(page, path, problems);
  }
  const auditorCtx = await browser.newContext({ viewport: { width: 360, height: 780 } });
  const a = await auditorCtx.newPage();
  await signInSeeded(a, seededStaff("auditor"), "/audit");
  await check(a, "/audit", problems);
  await auditorCtx.close();
  expect(problems).toEqual([]);
  expect(violations).toEqual([]);
});
