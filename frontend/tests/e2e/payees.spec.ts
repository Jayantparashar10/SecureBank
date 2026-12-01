import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { apiWrite, emailedCode, recordViolations, seededCustomer, signInSeeded, sql, STACK } from "./helpers";

// A cooling payee can't be paid (refused by the API; the
// transfer screen's PayeeSelect disables it, unit-tested); the 429 after too
// many lookups shows a clear message. Real stack, seeded dev database.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

test("add, confirm, cool down and remove a payee; the lookup limit", async ({ page }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);
  const c = seededCustomer();
  // Someone who isn't already this customer's payee.
  const [[handle, accountNumber]] = sql(
    `SELECT a.handle, a.account_number FROM accounts a JOIN users u ON u.id = a.user_id
     WHERE u.email LIKE 'seed.customer%' AND u.status = 'active' AND a.status = 'active' AND a.type = 'savings'
       AND a.user_id <> :'id'
       AND a.id NOT IN (SELECT payee_account_id FROM payees WHERE owner_user_id = :'id' AND status <> 'removed')
     ORDER BY random() LIMIT 1`,
    { id: c.userId },
  );
  await signInSeeded(page, c);

  await page.goto("/payees");
  await page.getByRole("button", { name: "Add payee" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Handle or account number").fill(handle);
  await dialog.getByRole("button", { name: "Look up" }).click();
  await expect(dialog.getByText(/^[A-Z]\*+ /)).toBeVisible(); // the masked name
  await dialog.getByLabel("Nickname").fill("E2E payee");
  const sent = Date.now();
  await dialog.getByRole("button", { name: "Add and email me a code" }).click();
  await expect(dialog.getByRole("heading", { name: "Confirm E2E payee" })).toBeVisible();
  await dialog.getByLabel("Code from the email").pressSequentially(await emailedCode(c.email, "Confirm your new SecureBank payee", sent));
  await dialog.getByRole("button", { name: "Confirm payee" }).click();
  await expect(dialog.getByRole("heading", { name: "Payee added" })).toBeVisible();
  await dialog.getByRole("button", { name: "Done" }).click();

  const row = page.getByRole("listitem").filter({ hasText: "E2E payee" });
  await expect(row.getByText(/^Can be paid in (10:00|9:[0-5][0-9])$/)).toBeVisible();
  await expect(row.getByText(`XXXXXXXX${accountNumber.slice(-4)}`)).toBeVisible();

  // A cooling payee can't be paid: the API refuses the transfer.
  const payees = (await (await page.request.get("/api/payees")).json()) as { id: string; nickname: string; status: string }[];
  const cooling = payees.find((p) => p.nickname === "E2E payee")!;
  expect(cooling.status).toBe("cooling");
  const accounts = (await (await page.request.get("/api/accounts")).json()) as { id: string }[];
  const refused = await apiWrite(page, "POST", "/api/transfers", { from_account_id: accounts[0].id, payee_id: cooling.id, amount: "1.00", remark: "" }, { "Idempotency-Key": randomUUID() });
  expect(refused.status()).toBe(409);
  expect((await refused.json()).error.message).toMatch(/can be paid from|IST/i);

  // Remove it, after the confirmation.
  await row.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Remove" }).click();
  await expect(page.getByRole("listitem").filter({ hasText: "E2E payee" })).toHaveCount(0);

  // The 11th lookup in the hour (10 per user): a clear message in the dialog.
  for (let i = 0; i < 9; i++) {
    expect((await apiWrite(page, "POST", "/api/payees/lookup", { handle_or_account: handle })).status()).toBe(200);
  }
  await page.getByRole("button", { name: "Add payee" }).click();
  await dialog.getByLabel("Handle or account number").fill(handle);
  await dialog.getByRole("button", { name: "Look up" }).click();
  await expect(dialog.getByText(/^You've looked up the most payees allowed this hour \(10\)\. Try again in \d+ min\.$/)).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Look up" })).toBeDisabled();

  expect(violations).toEqual([]);
});
