import { expect, test } from "@playwright/test";

import { formatAmount } from "../../src/lib/money";
import { emailedCode, recordViolations, seededCustomer, setPin, signInSeeded, sql, STACK } from "./helpers";

// Double-clicking Continue creates one transfer; a 423 PIN lock ends the flow
// with next steps; the receipt matches the ledger. Real stack, seeded dev
// database. Amounts stay under every fraud-hold threshold (the sign-in is a
// new device), so the transfer completes.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

const PIN = "246813";

test("send money: one draft per double click, receipt matches the ledger, PIN lock ends the flow", async ({ page }) => {
  test.setTimeout(150_000);
  const violations = await recordViolations(page);
  const c = seededCustomer();
  setPin(c.userId, PIN);
  await signInSeeded(page, c);
  const started = new Date().toISOString();
  const drafts = () =>
    Number(sql(`SELECT count(*) FROM transfers WHERE initiated_by = :'id' AND created_at >= :'t'`, { id: c.userId, t: started })[0][0]);

  // Details → double-click Continue → exactly one draft.
  await page.getByRole("navigation").getByRole("link", { name: "Send money" }).click();
  await page.waitForURL("**/transfer");
  const payee = page.getByLabel("To").locator("option:not([disabled])").nth(1); // [0] is the placeholder
  await page.getByLabel("To").selectOption((await payee.getAttribute("value"))!);
  await page.getByLabel("Amount (₹)").fill("50.25");
  await page.getByLabel("Remark (optional)").fill("E2E rent");
  await page.getByRole("button", { name: "Continue" }).dblclick();
  await expect(page.getByRole("heading", { name: "Check the transfer" })).toBeVisible();
  await expect(page.getByTestId("amount")).toHaveText("₹50.25");
  expect(drafts()).toBe(1);

  // PIN → emailed code → receipt.
  await page.getByRole("button", { name: "Continue to PIN" }).click();
  await page.getByLabel("Transaction PIN").fill(PIN);
  const sent = Date.now();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Enter the emailed code" })).toBeVisible();
  await page.getByLabel("Code from the email").pressSequentially(await emailedCode(c.email, "Confirm your SecureBank transfer", sent));
  await page.getByRole("button", { name: "Confirm transfer" }).click();
  await expect(page.getByRole("heading", { name: "Money sent" })).toBeVisible();
  const reference = (await page.getByTestId("reference").textContent())!;
  const shownBalance = (await page.getByTestId("new-balance").textContent())!;

  // The receipt matches the ledger: the statement line (ledger-backed), the
  // account balance and the ledger rows themselves.
  const tx = (await (await page.request.get(`/api/accounts/${c.accountId}/transactions?limit=1`)).json()).items[0];
  expect([tx.reference, tx.amount, tx.direction, tx.status, tx.remark]).toEqual([reference, "50.25", "debit", "completed", "E2E rent"]);
  expect(formatAmount(tx.balance_after)).toBe(shownBalance);
  const account = await (await page.request.get(`/api/accounts/${c.accountId}`)).json();
  expect(formatAmount(account.balance)).toBe(shownBalance);
  const ledger = sql(
    `SELECT l.amount_paise, a.id = :'acct' FROM ledger_entries l JOIN transfers t ON t.id = l.transfer_id JOIN accounts a ON a.id = l.account_id
     WHERE t.reference = :'ref' ORDER BY l.amount_paise`,
    { acct: c.accountId, ref: reference },
  );
  expect(ledger).toEqual([["-5025", "t"], ["5025", "f"]]);
  expect(drafts()).toBe(1);

  // The transfer's own page agrees.
  await page.getByRole("link", { name: "View transfer details" }).click();
  await expect(page.getByText(reference)).toBeVisible();
  await expect(page.getByTestId("amount")).toHaveText("₹50.25");
  await expect(page.getByText("Completed", { exact: true }).first()).toBeVisible();

  // Three wrong PINs: the 3rd locks the PIN, cancels the transfer and says what to do.
  await page.goto("/transfer");
  await page.getByLabel("To").selectOption((await payee.getAttribute("value"))!);
  await page.getByLabel("Amount (₹)").fill("10");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Continue to PIN" }).click();
  for (const left of ["2 attempts left", "1 attempt left"]) {
    await page.getByLabel("Transaction PIN").fill("000000");
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByText(new RegExp(left))).toBeVisible();
  }
  await page.getByLabel("Transaction PIN").fill("000000");
  await page.getByRole("button", { name: "Continue" }).click();
  const alert = page.getByRole("main").getByRole("alert");
  await expect(alert.getByRole("heading", { name: "Your PIN is locked" })).toBeVisible();
  await expect(alert).toContainText("reset your Transaction PIN in Settings");
  await expect(page.getByLabel("Transaction PIN")).toHaveCount(0);
  expect(sql(`SELECT status FROM transfers WHERE initiated_by = :'id' AND created_at >= :'t' ORDER BY created_at DESC LIMIT 1`, { id: c.userId, t: started })).toEqual([["cancelled"]]);

  expect(violations).toEqual([]);
});
