import { randomInt } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";

import { recordViolations, signUp, STACK, totp } from "./helpers";

// Wrong password, unknown ID and a locked account each show
// the intended message; a recovery code works once. Real stack (E2E_STACK=1).
test.skip(!STACK, "set E2E_STACK=1 with the local stack running");

const GENERIC = "Invalid Customer ID or password.";
const unknownId = () => `SB${randomInt(1e8).toString().padStart(8, "0")}`;

async function submitLogin(page: Page, customerId: string, password: string) {
  await page.getByLabel("Customer ID").fill(customerId);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL("**/login?reason=signed-out");
}

test("sign-in messages, a recovery code that works once, and the lock", async ({ page }) => {
  test.setTimeout(180_000);
  const violations = await recordViolations(page);
  const user = await signUp(page);
  await signOut(page);

  // Wrong password and unknown ID: the same generic message.
  await submitLogin(page, user.customerId, "not-the-password-123");
  await expect(page.getByRole("main").getByRole("alert")).toContainText(GENERIC);
  await submitLogin(page, unknownId(), "not-the-password-123");
  await expect(page.getByRole("main").getByRole("alert")).toContainText(GENERIC);

  // A recovery code signs in (onboarding resumes at its step)...
  await submitLogin(page, user.customerId, user.password);
  await page.waitForURL("**/login/verify");
  await page.getByRole("button", { name: "Use a recovery code" }).click();
  await page.getByLabel("Recovery code").fill(user.recoveryCodes[0]);
  await page.getByRole("button", { name: "Verify" }).click();
  await page.waitForURL("**/onboarding/pin");
  await signOut(page);

  // ...once.
  await submitLogin(page, user.customerId, user.password);
  await page.waitForURL("**/login/verify");
  await page.getByRole("button", { name: "Use a recovery code" }).click();
  await page.getByLabel("Recovery code").fill(user.recoveryCodes[0]);
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByText("That recovery code is incorrect or already used.")).toBeVisible();

  // The authenticator app still works (the next step's code: the current one was used at setup).
  await page.getByRole("button", { name: "Use the authenticator app" }).click();
  await page.getByLabel("Authenticator code").pressSequentially(totp(user.key, Date.now() + 30_000));
  await page.getByRole("button", { name: "Verify" }).click();
  await page.waitForURL("**/onboarding/pin");
  await signOut(page);

  // Five failures lock the ID (an unknown one, which behaves the same): the
  // CAPTCHA from the 3rd, the unlock time at the 5th.
  const id = unknownId();
  for (let i = 1; i <= 5; i++) {
    if (i >= 4) await expect(page.locator('input[name="cf-turnstile-response"]')).not.toHaveValue("", { timeout: 20_000 });
    await submitLogin(page, id, `wrong-password-${i}`);
    if (i < 5) await expect(page.getByRole("main").getByRole("alert")).toContainText(GENERIC);
    if (i === 3) await expect(page.locator('input[name="cf-turnstile-response"]')).toBeAttached();
  }
  await expect(page.getByRole("main").getByRole("alert")).toContainText(/Too many failed sign-in attempts\. Try again after .+ IST\./);

  expect(violations).toEqual([]);
});
