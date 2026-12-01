import { expect, test } from "@playwright/test";

import { recordViolations, seededCustomer, sendMoney, setPin, signInSeeded, sql, STACK } from "./helpers";

// A completed transfer shows a debit notification for the
// sender and a credit notification for the receiver. Real stack, seeded DB.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

const PIN = "246813";

test("a transfer notifies the sender (debit) and the receiver (credit)", async ({ page, browser }) => {
  test.setTimeout(150_000);
  const violations = await recordViolations(page);
  const sender = seededCustomer();
  setPin(sender.userId, PIN);
  const [[payeeId, receiverId]] = sql(
    `SELECT p.id, a.user_id FROM payees p JOIN accounts a ON a.id = p.payee_account_id
     WHERE p.owner_user_id = :'id' AND p.status = 'active' AND a.status = 'active' ORDER BY random() LIMIT 1`,
    { id: sender.userId },
  );
  await signInSeeded(page, sender);
  const reference = await sendMoney(page, sender, payeeId, "20.50", PIN);

  // Sender: the bell counts it and the page shows the debit.
  await expect(page.getByRole("navigation").getByTestId("unread-count")).toBeVisible();
  await page.getByRole("navigation").getByRole("link", { name: /Notifications/ }).click();
  const debit = page.getByRole("listitem").filter({ hasText: reference });
  await expect(debit).toContainText("Unread: Money sent");
  await expect(debit).toContainText("₹20.50 was sent");
  await debit.getByRole("button", { name: "Mark as read" }).click();
  await expect(debit.getByRole("button", { name: "Mark as read" })).toHaveCount(0);
  await expect(debit).not.toContainText("Unread:");

  // Receiver, in another browser: the credit.
  const receiver = seededCustomer(receiverId);
  const other = await browser.newContext();
  const theirs = await other.newPage();
  const theirViolations = await recordViolations(theirs);
  await signInSeeded(theirs, receiver);
  await theirs.goto("/notifications");
  const credit = theirs.getByRole("listitem").filter({ hasText: reference });
  await expect(credit).toContainText("Money received");
  await expect(credit).toContainText("₹20.50 was received");
  await other.close();

  expect(violations).toEqual([]);
  expect(theirViolations).toEqual([]);
});
