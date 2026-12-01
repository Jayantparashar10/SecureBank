import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import * as nodeCrypto from "node:crypto";
import { createHmac, randomBytes, randomInt, randomUUID } from "node:crypto";

import AxeBuilder from "@axe-core/playwright";
import { expect, type BrowserContext, type Locator, type Page } from "@playwright/test";

// recordViolations collects every CSP violation the page reports.
export async function recordViolations(page: Page) {
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (/content security policy/i.test(msg.text())) violations.push(msg.text());
  });
  await page.exposeFunction("__reportCspViolation", (v: string) => violations.push(v));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      (window as unknown as { __reportCspViolation: (v: string) => void }).__reportCspViolation(
        `${e.violatedDirective} blocked ${e.blockedURI || "inline"}`,
      );
    });
  });
  return violations;
}

type Role = "customer" | "support" | "manager" | "auditor";
export type FakeSession = {
  role?: Role;
  level?: "onboarding" | "full";
  step?: "verify_email" | "totp_setup" | "pin_setup" | "kyc" | "kyc_pending" | null;
  idleInMs?: number; // default 5 minutes
  previousLogin?: { at: string; ip: string } | null;
};

const envelope = (code: string, message: string) => ({ error: { code, message }, request_id: "e2e" });

// mockApi stands in for the Go API in every tab of the context. The session
// ends at /auth/logout, as the real one does; a sign-in (any password, any
// code) starts a customer session.
export async function mockApi(context: BrowserContext, session: FakeSession | null) {
  let current = session;
  const absolute = Date.now() + 30 * 60_000;
  let idle = Date.now() + (session?.idleInMs ?? 5 * 60_000);
  const headers = () => ({
    "X-Session-Idle-Expires": new Date(idle).toISOString(),
    "X-Session-Absolute-Expires": new Date(absolute).toISOString(),
  });

  await context.route("**/api/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    switch (path) {
      case "/api/auth/csrf":
        return route.fulfill({ json: { csrf_token: "e2e-token" } });
      case "/api/auth/me":
        if (!current) return route.fulfill({ status: 401, json: envelope("unauthenticated", "Please sign in to continue.") });
        return route.fulfill({
          headers: headers(),
          json: {
            user: { customer_id: "SB12345678", full_name: "Asha Rao", role: current.role ?? "customer", status: "active" },
            auth_level: current.level ?? "full",
            onboarding_step: current.step ?? null,
            previous_login: current.previousLogin ?? null,
            idle_expires_at: new Date(idle).toISOString(),
            absolute_expires_at: new Date(absolute).toISOString(),
          },
        });
      case "/api/auth/session/keepalive":
        idle = Math.min(Date.now() + 5 * 60_000, absolute);
        return route.fulfill({
          headers: headers(),
          json: { idle_expires_at: new Date(idle).toISOString(), absolute_expires_at: new Date(absolute).toISOString() },
        });
      case "/api/auth/login":
        return route.fulfill({ json: { next: "totp" } });
      case "/api/auth/login/totp":
        current = { role: "customer", previousLogin: { at: "2026-11-29T04:00:00Z", ip: "203.0.113.7" } };
        return route.fulfill({
          json: {
            user: { customer_id: "SB12345678", full_name: "Asha Rao", role: "customer", status: "active" },
            previous_login: { at: "2026-11-29T04:00:00Z", ip: "203.0.113.7" },
            new_device: true,
          },
        });
      case "/api/accounts":
        return route.fulfill({ json: [] });
      case "/api/me/notifications":
        return route.fulfill({ json: { items: [], unread_count: 0, next_cursor: null } });
      case "/api/limits":
        return route.fulfill({
          json: { per_transfer: "25000.00", daily: "50000.00", used_today: "0.00", daily_remaining: "50000.00", daily_used_percent: 0, transfers_this_hour: 0, hourly_max: 5 },
        });
      case "/api/auth/logout":
        current = null;
        return route.fulfill({ status: 204 });
      default:
        return route.fulfill({ status: 404, json: envelope("not_found", "Not found.") });
    }
  });
}

// ---- Real-stack helpers (E2E_STACK=1: the Go API, Postgres and Mailpit running) ----

export const STACK = process.env.E2E_STACK === "1";
const MAILPIT = process.env.E2E_MAILPIT_URL ?? "http://127.0.0.1:8025";

// totp computes an RFC 6238 code (SHA-1, 30 s, 6 digits) from a base32 key,
// as an authenticator app would.
export function totp(base32Key: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32Key.replace(/[\s=]/g, "").toUpperCase()) {
    const v = alphabet.indexOf(ch);
    if (v < 0) throw new Error(`not base32: ${ch}`);
    bits += v.toString(2).padStart(5, "0");
  }
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

// emailedCode waits for the newest email to `to` matching `subject` (sent at
// or after `since`, epoch ms) and returns the 6-digit code in it.
export async function emailedCode(to: string, subject: string, since = 0, timeoutMs = 15_000): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const search = await fetch(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${to}" subject:"${subject}"`)}`);
    const { messages } = (await search.json()) as { messages: { ID: string; Created: string }[] };
    const fresh = messages.filter((m) => Date.parse(m.Created) >= since - 2000); // allow for clock rounding
    if (fresh.length > 0) {
      const msg = (await (await fetch(`${MAILPIT}/api/v1/message/${fresh[0].ID}`)).json()) as { Text: string };
      const code = msg.Text.match(/\b(\d{6})\b/)?.[1];
      if (code) return code;
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`no "${subject}" email to ${to}`);
}

export type NewUser = { email: string; password: string; customerId: string; key: string; recoveryCodes: string[] };

// signUp registers a new customer through the UI and sets up the
// authenticator; it ends on the PIN step.
export async function signUp(page: Page): Promise<NewUser> {
  clearLocalLimits();
  const n = randomInt(1e9).toString().padStart(9, "0");
  const user = { email: `e2e.${n}@example.com`, password: `violet-harbour-${n}-lantern` };

  await page.goto("/register");
  await page.getByLabel("Full name").fill("Esha Tester");
  await page.getByLabel("Email").fill(user.email);
  await page.getByLabel("Mobile number").fill(`9${n}`);
  await page.getByLabel("Password").fill(user.password);
  await expect(page.locator('input[name="cf-turnstile-response"]')).not.toHaveValue("", { timeout: 20_000 });
  await page.getByRole("button", { name: "Create account" }).click();

  await page.waitForURL("**/onboarding/verify-email");
  await page.getByLabel("Code from the email").fill(await emailedCode(user.email, "Your SecureBank verification code"));
  await page.getByRole("button", { name: "Verify" }).click();
  const customerId = (await page.locator("p.font-mono").textContent())!.trim();
  expect(customerId).toMatch(/^SB[0-9]{8}$/);
  await page.getByRole("button", { name: "Continue" }).click();

  await page.waitForURL("**/onboarding/authenticator");
  await page.getByRole("button", { name: "Show QR code" }).click();
  await expect(page.getByRole("img", { name: /QR code/ })).toBeVisible();
  const key = (await page.locator("code").textContent())!.trim();
  await page.getByLabel("6-digit code from the app").fill(totp(key));
  await page.getByRole("button", { name: "Confirm" }).click();
  const codes = page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem");
  await expect(codes).toHaveCount(10);
  const recoveryCodes = (await codes.allTextContents()).map((c) => c.trim());
  await page.getByLabel("I have saved these codes somewhere safe.").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL("**/onboarding/pin");

  return { ...user, customerId, key, recoveryCodes };
}

// ---- Dev database (real-stack specs only): psql in the Docker Postgres, as sb_migrator ----

const DB_CONTAINER = process.env.E2E_DB_CONTAINER ?? "secure-bank-postgres-1";

// sql runs statements with psql variables (:'name', quoted by psql) and
// returns the rows as arrays of fields.
export function sql(statements: string, vars: Record<string, string> = {}): string[][] {
  const args = ["exec", "-i", DB_CONTAINER, "psql", "-U", "sb_migrator", "-d", "securebank", "-X", "-q", "-At", "-F", "\t", "-v", "ON_ERROR_STOP=1"];
  for (const [k, v] of Object.entries(vars)) args.push("-v", `${k}=${v}`);
  const out = execFileSync("docker", args, { input: statements, encoding: "utf8" });
  return out.split("\n").filter(Boolean).map((line) => line.split("\t"));
}

// Node 24 has crypto.argon2Sync; the project's @types/node (20) doesn't declare it yet.
type Argon2Sync = (
  algorithm: "argon2id",
  p: { message: string; nonce: Buffer; memory: number; passes: number; parallelism: number; tagLength: number },
) => Buffer;
const { argon2Sync } = nodeCrypto as unknown as { argon2Sync: Argon2Sync };

const argon2 = (message: string, salt: Buffer) =>
  argon2Sync("argon2id", { message, nonce: salt, memory: 19456, passes: 2, parallelism: 1, tagLength: 32 });

// The API's password hash: Argon2id m=19 MiB, t=2, p=1, 16-byte salt, 32-byte key (alexedwards/argon2id format).
function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const key = argon2(password, salt);
  const b64 = (b: Buffer) => b.toString("base64").replace(/=+$/, "");
  return `$argon2id$v=19$m=19456,t=2,p=1$${b64(salt)}$${b64(key)}`;
}

export type SeededUser = { userId: string; customerId: string; email: string; password: string };
export type SeededCustomer = SeededUser & { accountId: string };

// seededCustomer takes a random active customer from the seeded dev database
// (cmd/seed) and resets it as the attack suite does: a new password, no
// authenticator (so the sign-in re-enrols through the real flow), no recent
// sign-in failures or codes.
// With userId, that customer is reset instead of a random one.
export function seededCustomer(userId = ""): SeededCustomer {
  const [row] = sql(
    `SELECT u.id, u.customer_id, u.email, a.id FROM users u JOIN accounts a ON a.user_id = u.id
    WHERE u.email LIKE 'seed.customer%' AND u.status = 'active' AND a.type = 'savings' AND a.status = 'active'
      AND (:'uid' <> '' OR NOT EXISTS (SELECT 1 FROM transfers t WHERE t.initiated_by = u.id AND t.created_at > now() - interval '1 hour'))
      AND (:'uid' = '' OR u.id::text = :'uid')
    ORDER BY random() LIMIT 1`,
    { uid: userId },
  );
  if (!row) throw new Error("no seeded customer: run cmd/seed on the dev database");
  const [id, customerId, email, accountId] = row;
  return { userId: id, customerId, email, accountId, password: resetSeeded(id, customerId) };
}

// seededStaff resets the seeded staff member of that role (cmd/seed's
// seed.<role>@…) the same way.
export function seededStaff(role: "support" | "manager" | "auditor"): SeededUser {
  const [row] = sql(`SELECT id, customer_id, email FROM users WHERE email LIKE 'seed.' || :'role' || '@%' AND role = :'role'`, { role });
  if (!row) throw new Error(`no seeded ${role}: run cmd/seed on the dev database`);
  const [id, customerId, email] = row;
  return { userId: id, customerId, email, password: resetSeeded(id, customerId) };
}

// resetSeeded gives a seeded user a new password and no authenticator, and
// clears recent sign-in failures, codes and the lookup limit.
function resetSeeded(id: string, customerId: string): string {
  const password = `e2e-${randomBytes(9).toString("base64url")}-harbour`;
  sql(
    `UPDATE users SET password_hash = :'hash' WHERE id = :'id';
     DELETE FROM recovery_codes WHERE user_id = :'id';
     DELETE FROM totp_credentials WHERE user_id = :'id';
     DELETE FROM login_events WHERE customer_id_attempted = :'cid';
     DELETE FROM otp_challenges WHERE user_id = :'id';
     DELETE FROM rate_limits WHERE key = 'payee_lookup:' || :'id';`,
    { hash: hashPassword(password), id, cid: customerId },
  );
  return password;
}

// signInSeeded signs a seededCustomer() in through the real re-enrolment flow
// (email code → new authenticator → recovery codes) and lands on the
// dashboard. Returns the new authenticator key.
export async function signInSeeded(page: Page, c: SeededUser, home = "/dashboard"): Promise<string> {
  clearLocalLimits();
  await page.goto("/login");
  await page.getByLabel("Customer ID").fill(c.customerId);
  await page.getByLabel("Password").fill(c.password);
  const sent = Date.now();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Set up your authenticator again" })).toBeVisible();
  await page.getByLabel("Code from the email").pressSequentially(await emailedCode(c.email, "Your SecureBank security code", sent));
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Show QR code" }).click();
  const key = (await page.locator("code").textContent())!.trim();
  await page.getByLabel("6-digit code from the app").fill(totp(key));
  await page.getByRole("button", { name: "Confirm" }).click();
  await page.getByLabel("I have saved these codes somewhere safe.").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL(`**${home}`);
  return key;
}

// freshCode is an authenticator code the API will accept now: the replay
// guard (one use per 30 s step) is reset in the database instead of waiting.
export function freshCode(userId: string, key: string): string {
  sql(`UPDATE totp_credentials SET last_used_step = 0 WHERE user_id = :'id'`, { id: userId });
  return totp(key);
}

// signIn signs an enrolled user in with password + authenticator code.
export async function signIn(page: Page, c: SeededUser, password: string, key: string, home = "/dashboard"): Promise<void> {
  clearLocalLimits();
  await page.goto("/login");
  await page.getByLabel("Customer ID").fill(c.customerId);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL("**/login/verify");
  await page.getByLabel("Authenticator code").pressSequentially(freshCode(c.userId, key));
  await page.getByRole("button", { name: "Verify" }).click();
  await page.waitForURL(`**${home}`);
}

// apiWrite sends a JSON write through the page's session, with a CSRF token.
export async function apiWrite(page: Page, method: "POST" | "DELETE", path: string, body?: object, headers: Record<string, string> = {}) {
  const { csrf_token } = await (await page.request.get("/api/auth/csrf")).json();
  return page.request.fetch(path, { method, data: body, headers: { "X-CSRF-Token": csrf_token, ...headers } });
}

// PIN_PEPPER from the environment or the backend's local .env (E2E_BACKEND_ENV).
function pinPepper(): Buffer {
  let b64 = process.env.PIN_PEPPER;
  if (!b64) {
    const env = readFileSync(process.env.E2E_BACKEND_ENV ?? "../backend/.env", "utf8");
    b64 = /^PIN_PEPPER=["']?([^"'\n]+)["']?$/m.exec(env)?.[1];
  }
  if (!b64) throw new Error("PIN_PEPPER not found");
  return Buffer.from(b64, "base64");
}

// setPin gives the user a known Transaction PIN, unlocked: the API's
// Argon2id over hex(HMAC-SHA256(PIN_PEPPER, pin)).
export function setPin(userId: string, pin: string): void {
  const salt = randomBytes(16);
  const b64 = (b: Buffer) => b.toString("base64").replace(/=+$/, "");
  const peppered = createHmac("sha256", pinPepper()).update(pin).digest("hex");
  const hash = `$argon2id$v=19$m=19456,t=2,p=1$${b64(salt)}$${b64(argon2(peppered, salt))}`;
  sql(
    `INSERT INTO transaction_pins (user_id, pin_hash) VALUES (:'id', :'hash')
     ON CONFLICT (user_id) DO UPDATE SET pin_hash = EXCLUDED.pin_hash, failed_count = 0, locked_until = NULL`,
    { id: userId, hash },
  );
}

// sendMoney makes a completed transfer through the API as the signed-in
// customer c (PIN set with setPin, code from Mailpit); returns its reference.
export async function sendMoney(page: Page, c: SeededCustomer, payeeId: string, amount: string, pin: string): Promise<string> {
  const created = await apiWrite(page, "POST", "/api/transfers", { from_account_id: c.accountId, payee_id: payeeId, amount, remark: "" }, { "Idempotency-Key": randomUUID() });
  expect(created.status()).toBe(201);
  const { transfer_id: id } = await created.json();
  const sent = Date.now();
  const pinRes = await apiWrite(page, "POST", `/api/transfers/${id}/pin`, { pin });
  expect(pinRes.status()).toBe(200);
  const { challenge_id } = await pinRes.json();
  const otp = await emailedCode(c.email, "Confirm your SecureBank transfer", sent);
  const done = await apiWrite(page, "POST", `/api/transfers/${id}/confirm`, { challenge_id, otp });
  expect(done.status()).toBe(200);
  const result = await done.json();
  expect(result.status).toBe("completed");
  return result.reference;
}

// clearLocalLimits resets this machine's per-IP counters (sign-in 20 per
// 15 min, sign-up 5 per hour, 300 requests a minute) on the dev database, as
// the attack suite does between phases: the real-stack specs together sign
// in more often than one person would. Per-customer lockouts are untouched.
export function clearLocalLimits(): void {
  sql(`DELETE FROM rate_limits WHERE key IN ('login:127.0.0.1', 'register:127.0.0.1', 'global:127.0.0.1', 'login:::1', 'register:::1', 'global:::1')`);
}

// seriousA11yIssues runs axe (WCAG 2.1 A and AA rules) on the page as it is
// now and lists the serious and critical violations.
export async function seriousA11yIssues(page: Page): Promise<string[]> {
  const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  return result.violations
    .filter((v) => v.impact === "serious" || v.impact === "critical")
    .map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
}

// scrollsSideways: the page itself is wider than the viewport. (A wide
// table inside its own scrolling region doesn't count.)
export function scrollsSideways(page: Page): Promise<boolean> {
  return page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
}

// tabTo presses Tab until the locator has the keyboard focus (or fails).
export async function tabTo(page: Page, target: Locator, max = 60): Promise<void> {
  for (let i = 0; i < max; i++) {
    if (await target.evaluate((el) => el === document.activeElement).catch(() => false)) return;
    await page.keyboard.press("Tab");
  }
  throw new Error(`Tab never reached ${target}`);
}

// focusRing: the focused element draws a clear indicator (our 2 px outline or
// shadcn's ring, which is a box-shadow).
export function focusRing(target: Locator): Promise<boolean> {
  return target.evaluate((el) => {
    const s = getComputedStyle(el);
    // >= 2 px: Chromium's own faint 1 px outline doesn't count.
    return (s.outlineStyle !== "none" && parseFloat(s.outlineWidth) >= 2) || s.boxShadow !== "none";
  });
}
