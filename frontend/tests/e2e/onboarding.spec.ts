import { expect, test } from "@playwright/test";

import { recordViolations, signUp, STACK } from "./helpers";

// A new user reaches "Verification pending" using only the UI,
// with the email code read from Mailpit. Needs the real stack: the Go API on
// LOCAL_API_ORIGIN (set at build time), Postgres, Mailpit, Turnstile test keys.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running");

// A tiny, plain PDF: a sample document, never a real ID.
const SAMPLE_PDF = Buffer.from(
  "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n",
);

test("a new customer signs up and reaches 'Verification pending'", async ({ page }) => {
  test.setTimeout(120_000);
  const violations = await recordViolations(page);

  // Register, verify the email (code from Mailpit), set up the authenticator.
  await signUp(page);

  // 3. PIN.
  await page.getByLabel("PIN", { exact: true }).fill("482915");
  await page.getByLabel("Confirm PIN").fill("482915");
  await page.getByRole("button", { name: "Set PIN" }).click();

  // 4. KYC upload.
  await page.waitForURL("**/onboarding/kyc");
  await page.getByLabel("Document type").selectOption("passport");
  await page.getByLabel("File").setInputFiles({ name: "sample.pdf", mimeType: "application/pdf", buffer: SAMPLE_PDF });
  await page.getByRole("button", { name: "Upload" }).click();

  // 5. Pending.
  await page.waitForURL("**/onboarding/pending");
  await expect(page.getByRole("heading", { name: "Verification pending" })).toBeVisible();

  // Steps can't be repeated from the UI: an earlier step's page returns here.
  await page.goto("/onboarding/pin");
  await page.waitForURL("**/onboarding/pending");

  expect(violations).toEqual([]);
});
