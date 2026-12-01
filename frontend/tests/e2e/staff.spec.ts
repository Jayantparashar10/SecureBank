import { expect, test } from "@playwright/test";

import { recordViolations, seededStaff, signIn, signInSeeded, signUp, sql, STACK } from "./helpers";

// Customer uploads → support approves → welcome credit appears; a support
// user never sees Approve. Real stack, seeded dev database (support and
// manager), one new registration per run.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

const SAMPLE_PDF = Buffer.from(
  "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n",
);

test("upload → support approves → welcome credit; only another manager may approve a request", async ({ page, browser }) => {
  test.setTimeout(180_000);
  const violations = await recordViolations(page);

  // Customer: sign up, PIN, upload.
  const customer = await signUp(page);
  await page.getByLabel("PIN", { exact: true }).fill("482915");
  await page.getByLabel("Confirm PIN").fill("482915");
  await page.getByRole("button", { name: "Set PIN" }).click();
  await page.waitForURL("**/onboarding/kyc");
  await page.getByLabel("Document type").selectOption("passport");
  await page.getByLabel("File").setInputFiles({ name: "sample.pdf", mimeType: "application/pdf", buffer: SAMPLE_PDF });
  await page.getByRole("button", { name: "Upload" }).click();
  await page.waitForURL("**/onboarding/pending");

  // Support: the document is in the queue; approve it.
  const support = seededStaff("support");
  const supportCtx = await browser.newContext();
  const s = await supportCtx.newPage();
  const supportViolations = await recordViolations(s);
  await signInSeeded(s, support, "/staff");
  await s.getByRole("navigation").getByRole("link", { name: "KYC" }).click();
  await s.getByRole("link", { name: new RegExp(customer.customerId) }).click();
  await expect(s.getByRole("link", { name: "Download the document" })).toHaveAttribute("download", "");
  await s.getByRole("button", { name: "Approve" }).click();
  await s.getByRole("dialog").getByRole("button", { name: "Approve" }).click();
  await expect(s.getByText(/is open with the ₹10,000\.00 welcome credit/)).toBeVisible();

  // Support raises a request and never sees Approve or Reject on any request.
  await s.getByRole("navigation").getByRole("link", { name: "Requests" }).click();
  const raise = s.getByRole("region", { name: "Raise a request" });
  await raise.getByLabel("Type").selectOption("reset_authenticator");
  await raise.getByLabel("Customer ID").fill(customer.customerId);
  await raise.getByLabel("Reason").fill("E2E: maker-checker check");
  await raise.getByRole("button", { name: "Raise request" }).click();
  await expect(raise.getByRole("status")).toHaveText("Request raised. It waits for a manager.");
  const mine = s.getByRole("listitem").filter({ hasText: "E2E: maker-checker check" });
  await expect(mine).toContainText("(you)");
  await expect(s.getByRole("list", { name: "Requests" }).getByRole("button", { name: /Approve|Reject/ })).toHaveCount(0);

  // A manager (not the maker) can decide it: reject, so it does nothing.
  const manager = seededStaff("manager");
  const managerCtx = await browser.newContext();
  const m = await managerCtx.newPage();
  await signInSeeded(m, manager, "/staff");
  await m.goto("/staff/requests");
  const theirs = m.getByRole("listitem").filter({ hasText: "E2E: maker-checker check" });
  await expect(theirs.getByRole("button", { name: "Approve" })).toBeVisible();
  await theirs.getByRole("button", { name: "Reject" }).click();
  await m.getByRole("dialog").getByLabel("Reason").fill("E2E clean-up");
  await m.getByRole("dialog").getByRole("button", { name: "Reject" }).click();
  await expect(m.getByRole("listitem").filter({ hasText: "E2E: maker-checker check" })).toHaveCount(0);

  // Customer: the pending page sees the approval; sign in again; ₹10,000.00.
  await page.reload();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL("**/login?reason=approved");
  const [[userId]] = sql(`SELECT id FROM users WHERE customer_id = :'cid'`, { cid: customer.customerId });
  await signIn(page, { userId, customerId: customer.customerId, email: customer.email, password: customer.password }, customer.password, customer.key);
  await expect(page.getByTestId("balance").first()).toHaveText("₹10,000.00");
  await page.getByRole("link", { name: /Recent transactions|See all/ }).first().click();
  await expect(page.getByText("From SecureBank").first()).toBeVisible();

  await supportCtx.close();
  await managerCtx.close();
  expect(violations).toEqual([]);
  expect(supportViolations).toEqual([]);
});
