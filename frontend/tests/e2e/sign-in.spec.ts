import { expect, test } from "@playwright/test";

import { mockApi, recordViolations } from "./helpers";

// Sign-in in a real browser with a mocked API: the 6-box code input works
// under the strict CSP, and the finished sign-in shows the previous sign-in
// and the new-device notice. The real API's rules are tested by login.spec.ts.

test("two-step sign-in under the strict CSP, with the sign-in notices", async ({ context, page }) => {
  const violations = await recordViolations(page);
  await mockApi(context, null);
  await page.goto("/login");
  await page.getByLabel("Customer ID").fill("sb12345678");
  await page.getByLabel("Password").fill("correct horse battery");
  await page.getByRole("button", { name: "Sign in" }).click();

  await page.waitForURL("**/login/verify");
  const code = page.getByLabel("Authenticator code");
  await expect(code).toHaveAttribute("autocomplete", "one-time-code");
  await code.pressSequentially("246810");
  await page.getByRole("button", { name: "Verify" }).click();

  await page.waitForURL("**/dashboard");
  await expect(page.getByText(/Last sign-in: .+ IST from 203\.0\.113\.7/)).toBeVisible();
  await expect(page.getByText("New device: we've emailed you about this sign-in.")).toBeVisible();
  expect(violations).toEqual([]);
});

test("opening /login/verify directly goes back to /login", async ({ context, page }) => {
  await mockApi(context, null);
  await page.goto("/login/verify");
  await page.waitForURL(/\/login$/);
});
