import { expect, test } from "@playwright/test";

import { recordViolations, seededStaff, signInSeeded, sql, STACK } from "./helpers";

// After a manual database edit, the page reports the broken entry. Real stack,
// seeded dev database; the edited row is restored after.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

test("the auditor sees the log, and Verify chain names an edited entry", async ({ page }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);
  await signInSeeded(page, seededStaff("auditor"), "/audit");

  // The log: newest first, filterable by action.
  const table = page.getByRole("table");
  await expect(table.getByRole("row").nth(1)).toBeVisible();
  await page.getByLabel("Action").fill("login_succeeded");
  await page.getByRole("button", { name: "Show" }).click();
  await expect(table.getByRole("row").nth(1)).toContainText("login_succeeded");
  await expect(table.getByRole("row").filter({ hasNotText: "login_succeeded" })).toHaveCount(1); // the header

  const verify = page.getByRole("button", { name: "Verify chain" });
  const intact = page.getByText(/^Chain intact — [\d,]+ entries checked$/);
  await verify.click();
  await expect(intact).toBeVisible({ timeout: 30_000 });

  // Edit one older entry as the database owner, as an attacker with DB access would.
  const [[seq, original]] = sql(`SELECT seq, details::text FROM audit_log ORDER BY seq DESC OFFSET 25 LIMIT 1`);
  try {
    sql(`UPDATE audit_log SET details = details || '{"amount": "1.00"}'::jsonb WHERE seq = :'seq'`, { seq });
    await verify.click();
    await expect(page.getByText(`Broken at entry #${seq}`, { exact: true })).toBeVisible({ timeout: 30_000 });
    await expect(intact).toHaveCount(0);
  } finally {
    sql(`UPDATE audit_log SET details = :'orig'::jsonb WHERE seq = :'seq'`, { orig: original, seq });
  }
  await verify.click();
  await expect(intact).toBeVisible({ timeout: 30_000 });
  expect(violations).toEqual([]);
});
