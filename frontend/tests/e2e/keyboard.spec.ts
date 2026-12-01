import { expect, test } from "@playwright/test";

import { emailedCode, focusRing, recordViolations, seededCustomer, seriousA11yIssues, setPin, signInSeeded, STACK, tabTo } from "./helpers";

// The whole transfer flow can be completed with the keyboard alone, from the
// dashboard to the receipt. Every step shows a focus ring and has no serious
// axe issue. Real stack, seeded dev database.
test.skip(!STACK, "set E2E_STACK=1 with the local stack running and a seeded dev database");

const PIN = "246813";

test("send money with the keyboard alone", async ({ page }) => {
  test.setTimeout(150_000);
  const violations = await recordViolations(page);
  const c = seededCustomer();
  setPin(c.userId, PIN);
  await signInSeeded(page, c); // (sign-in has its own tests; from here on, keys only)
  const kb = page.keyboard;
  const axe: string[] = [];
  const scan = async (step: string) => axe.push(...(await seriousA11yIssues(page)).map((i) => `${step}: ${i}`));

  // Dashboard → "Send money" in the navigation.
  const sendLink = page.getByRole("navigation").getByRole("link", { name: "Send money" });
  await tabTo(page, sendLink);
  expect(await focusRing(sendLink)).toBe(true);
  await kb.press("Enter");
  await page.waitForURL("**/transfer");

  // Details: the heading has focus; tab to the payee, choose by typing its name.
  await expect(page.getByRole("heading", { name: "Send money" })).toBeFocused();
  const to = page.getByLabel("To");
  const option = to.locator("option:not([disabled])").nth(1); // [0] is the placeholder
  await expect(option).toBeAttached();
  const [value, name] = [(await option.getAttribute("value"))!, (await option.textContent())!];
  await tabTo(page, to);
  expect(await focusRing(to)).toBe(true);
  await kb.type(name.split(" (")[0]);
  await expect(to).toHaveValue(value);
  await tabTo(page, page.getByLabel("Amount (₹)")); // past the "Manage payees" link
  await kb.type("12.50");
  await scan("details");
  await kb.press("Enter"); // submits the form

  // Review: focus moves to the new step; tab to Continue to PIN.
  await expect(page.getByRole("heading", { name: "Check the transfer" })).toBeFocused();
  await scan("review");
  const toPin = page.getByRole("button", { name: "Continue to PIN" });
  await tabTo(page, toPin);
  expect(await focusRing(toPin)).toBe(true);
  await kb.press("Enter");

  // PIN.
  await expect(page.getByRole("heading", { name: "Enter your Transaction PIN" })).toBeFocused();
  await tabTo(page, page.getByLabel("Transaction PIN"));
  await kb.type(PIN);
  await scan("pin");
  const sent = Date.now();
  await kb.press("Enter");

  // Emailed code: six boxes, typed digit by digit (Backspace corrects one).
  await expect(page.getByRole("heading", { name: "Enter the emailed code" })).toBeFocused();
  const code = await emailedCode(c.email, "Confirm your SecureBank transfer", sent);
  await tabTo(page, page.getByLabel("Code from the email"));
  await kb.type(code.slice(0, 5) + "9");
  await kb.press("Backspace");
  await kb.type(code.slice(5));
  await expect(page.getByLabel("Code from the email")).toHaveValue(code);
  await scan("code");
  await kb.press("Enter");

  await expect(page.getByRole("heading", { name: "Money sent" })).toBeFocused();
  await expect(page.getByRole("main")).toContainText("₹12.50");
  await scan("receipt");
  expect(axe).toEqual([]);
  expect(violations).toEqual([]);
});
