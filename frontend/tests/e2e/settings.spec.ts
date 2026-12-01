import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { apiWrite, emailedCode, freshCode, recordViolations, seededCustomer, signIn, signInSeeded, sql, STACK } from "./helpers";

// Real stack, seeded dev database. The API keeps one full session per user, so
// a second browser's sign-in ends the first: the other browser is signed out on
// its next request, before and after the password change.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

test("password change: the other browser is signed out; the old password stops working", async ({ page, browser }) => {
  test.setTimeout(150_000);
  const violations = await recordViolations(page);
  const c = seededCustomer();
  const key = await signInSeeded(page, c); // browser A

  const contextB = await browser.newContext();
  const b = await contextB.newPage();
  const violationsB = await recordViolations(b);
  await signIn(b, c, c.password, key); // browser B

  // A's next request: signed out.
  await page.getByRole("navigation").getByRole("link", { name: "Payees" }).click();
  await page.waitForURL("**/login?reason=expired");

  // B changes the password and stays signed in.
  const newPassword = `changed-${randomUUID()}`;
  await b.goto("/settings/security");
  const form = b.getByRole("region", { name: "Change password" });
  await form.getByLabel("Current password").fill(c.password);
  await form.getByLabel("New password", { exact: true }).fill(newPassword);
  await form.getByLabel("Confirm new password").fill(newPassword);
  const sent = Date.now();
  await form.getByRole("button", { name: "Send code" }).click();
  await expect(form.getByText(/^Sent to [a-z]\*\*\*@example\.com/)).toBeVisible();
  await form.getByLabel("Code from the email").fill(await emailedCode(c.email, "Your SecureBank security code", sent));
  await form.getByLabel("Authenticator code").fill(freshCode(c.userId, key));
  await form.getByRole("button", { name: "Change password" }).click();
  await expect(form.getByRole("status")).toHaveText("Password changed. Any other signed-in sessions were ended.");
  await b.getByRole("navigation").getByRole("link", { name: "Dashboard" }).click();
  await b.waitForURL("**/dashboard");

  // A: the old password is refused, the new one works; then B is signed out.
  await page.getByLabel("Customer ID").fill(c.customerId);
  await page.getByLabel("Password").fill(c.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Invalid Customer ID or password.");
  await signIn(page, c, newPassword, key);
  await b.getByRole("navigation").getByRole("link", { name: "Payees" }).click();
  await b.waitForURL("**/login?reason=expired");

  await contextB.close();
  expect(violations).toEqual([]);
  expect(violationsB).toEqual([]);
});

test("freezing signs the user out and blocks transfers", async ({ page }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);
  const c = seededCustomer();
  try {
    const key = await signInSeeded(page, c);
    await page.goto("/settings/security");
    const freeze = page.getByRole("region", { name: "Freeze my account" });
    await freeze.getByLabel(/only SecureBank staff can unfreeze/).check();
    await freeze.getByLabel("Authenticator code").fill(freshCode(c.userId, key));
    await freeze.getByRole("button", { name: "Freeze my account" }).click();
    await page.waitForURL("**/login?reason=frozen");
    await expect(page.getByRole("status")).toContainText("Your account is frozen and you were signed out.");
    expect(sql(`SELECT u.status, a.status FROM users u JOIN accounts a ON a.user_id = u.id WHERE u.id = :'id'`, { id: c.userId })).toEqual([["frozen", "frozen"]]);

    // Signing in still works (to look); sending money doesn't.
    await signIn(page, c, c.password, key);
    await expect(page.getByRole("main").getByText("frozen", { exact: true })).toBeVisible();
    await page.goto("/transfer");
    await expect(page.getByLabel("From")).toContainText("No active account");
    const [[payeeId]] = sql(`SELECT id FROM payees WHERE owner_user_id = :'id' AND status = 'active' LIMIT 1`, { id: c.userId });
    const refused = await apiWrite(page, "POST", "/api/transfers", { from_account_id: c.accountId, payee_id: payeeId, amount: "10.00", remark: "" }, { "Idempotency-Key": randomUUID() });
    expect(refused.status()).toBe(409);
    expect(violations).toEqual([]);
  } finally {
    // Only staff can unfreeze; put the shared seeded customer back for other runs.
    sql(`UPDATE users SET status = 'active' WHERE id = :'id'; UPDATE accounts SET status = 'active' WHERE user_id = :'id'`, { id: c.userId });
  }
});
