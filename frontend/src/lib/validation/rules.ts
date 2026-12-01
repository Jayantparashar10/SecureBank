import { z } from "zod";

// No eval: zod would otherwise probe new Function(), which the strict CSP
// (no unsafe-eval) blocks and reports as a violation.
z.config({ jitless: true });

// The API's format rules, repeated for instant feedback only: the
// server re-checks everything. tests/unit/validation.test.ts runs these against
// contract/validation-cases.json, the same cases the Go tests use.
export const PATTERNS = {
  customer_id: /^SB[0-9]{8}$/,
  name: /^[A-Za-z][A-Za-z .'-]{1,59}$/,
  mobile: /^[6-9][0-9]{9}$/,
  otp: /^[0-9]{6}$/,
  pin: /^[0-9]{6}$/,
  nickname: /^[A-Za-z0-9 ]{1,30}$/,
  amount: /^[0-9]{1,7}(\.[0-9]{1,2})?$/,
  text: /^[^\x00-\x09\x0B-\x1F\x7F-\x9F]*$/,
} as const;

export const customerIdField = z.string().regex(PATTERNS.customer_id, "Your customer ID is SB followed by 8 digits.");
export const nameField = z
  .string()
  .regex(PATTERNS.name, "Use 2 to 60 letters, spaces, dots, apostrophes or hyphens, starting with a letter.");
export const emailField = z.email("Enter a valid email address.").max(254, "Use at most 254 characters.");
export const mobileField = z.string().regex(PATTERNS.mobile, "Enter a 10-digit Indian mobile number.");
export const otpField = z.string().regex(PATTERNS.otp, "Enter the 6-digit code.");
export const pinField = z.string().regex(PATTERNS.pin, "Your PIN is 6 digits.");
export const nicknameField = z.string().regex(PATTERNS.nickname, "Use 1 to 30 letters, digits or spaces.");
export const amountField = z.string().regex(PATTERNS.amount, "Enter an amount like 1500 or 1500.50.");
// Free text (remarks, reasons): no control characters except a newline.
export const textField = z.string().regex(PATTERNS.text, "Remove special control characters.");

// The server counts characters (Go runes), not UTF-16 units.
const chars = (s: string) => [...s].length;

export const registerSchema = z
  .object({
    full_name: nameField,
    email: emailField,
    mobile: mobileField,
    password: z
      .string()
      .refine((p) => chars(p) >= 10, "Use at least 10 characters.")
      .refine((p) => chars(p) <= 128, "Use at most 128 characters."),
    captcha_token: z.string().min(1, "Complete the check above the button."),
  })
  .refine((v) => !v.email || !v.password.toLowerCase().includes(v.email.toLowerCase()), {
    path: ["password"],
    message: "Your password can't contain your email address.",
  });

export const loginSchema = z.object({
  customer_id: customerIdField,
  password: z.string().min(1, "Enter your password.").max(1024, "Use at most 1024 characters."),
  captcha_token: z.string(),
});

export const pinSchema = z
  .object({ pin: pinField, pin_confirm: pinField })
  .refine((v) => v.pin === v.pin_confirm, { path: ["pin_confirm"], message: "The two PINs don't match." });
