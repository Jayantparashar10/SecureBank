import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it, vi } from "vitest";
import type { z } from "zod";

import {
  customerIdField,
  mobileField,
  nameField,
  nicknameField,
  amountField,
  textField,
  otpField,
  PATTERNS,
  pinField,
  pinSchema,
  registerSchema,
} from "@/lib/validation/rules";

type Cases = { fields: Record<string, { pattern: string; valid: string[]; invalid: string[] }> };
const cases: Cases = JSON.parse(readFileSync(resolve(__dirname, "../../../contract/validation-cases.json"), "utf8"));

const fields: Record<keyof typeof PATTERNS, z.ZodType> = {
  customer_id: customerIdField,
  name: nameField, mobile: mobileField, otp: otpField, pin: pinField, nickname: nicknameField, amount: amountField, text: textField };

describe("zod rules match the API's (contract/validation-cases.json)", () => {
  for (const [name, schema] of Object.entries(fields) as [keyof typeof PATTERNS, z.ZodType][]) {
    const c = cases.fields[name];
    it(`${name}: same pattern`, () => expect(PATTERNS[name].source).toBe(c.pattern));
    it.each(c.valid)(`${name} accepts %j`, (v) => expect(schema.safeParse(v).success).toBe(true));
    it.each(c.invalid)(`${name} refuses %j`, (v) => expect(schema.safeParse(v).success).toBe(false));
  }
});

describe("registration form", () => {
  const ok = { full_name: "Asha Rao", email: "asha@example.com", mobile: "9876543210", password: "correct horse battery", captcha_token: "t" };
  const errorsOf = (v: object) => {
    const r = registerSchema.safeParse(v);
    return r.success ? {} : Object.fromEntries(r.error.issues.map((i) => [i.path.join("."), i.message]));
  };

  it("accepts a valid form", () => expect(errorsOf(ok)).toEqual({}));
  it("counts characters as the server does, not UTF-16 units", () => {
    expect(errorsOf({ ...ok, password: "🔒".repeat(9) }).password).toBe("Use at least 10 characters.");
    expect(errorsOf({ ...ok, password: "🔒".repeat(10) })).toEqual({});
    expect(errorsOf({ ...ok, password: "🔒".repeat(128) })).toEqual({});
    expect(errorsOf({ ...ok, password: "🔒".repeat(129) }).password).toBe("Use at most 128 characters.");
  });
  it("refuses a password containing the email, ignoring case", () => {
    expect(errorsOf({ ...ok, password: "my ASHA@example.COM pass" }).password).toBe(
      "Your password can't contain your email address.",
    );
  });
  it("needs the CAPTCHA and a valid email", () => {
    const e = errorsOf({ ...ok, captcha_token: "", email: "not-an-email" });
    expect(Object.keys(e).sort()).toEqual(["captcha_token", "email"]);
  });
});

describe("PIN form", () => {
  it("needs both PINs to match", () => {
    const r = pinSchema.safeParse({ pin: "482915", pin_confirm: "482916" });
    expect(r.success).toBe(false);
    expect(r.error?.issues[0]).toMatchObject({ path: ["pin_confirm"], message: "The two PINs don't match." });
    expect(pinSchema.safeParse({ pin: "482915", pin_confirm: "482915" }).success).toBe(true);
  });
});

describe("zod under the strict CSP", () => {
  it("never evaluates code (no new Function probe for the CSP to report)", async () => {
    const { z } = await import("zod");
    const probe = vi.spyOn(globalThis, "Function");
    registerSchema.safeParse({});
    pinSchema.safeParse({ pin: "1", pin_confirm: "2" });
    expect(z.config().jitless).toBe(true);
    expect(probe).not.toHaveBeenCalled();
  });
});
