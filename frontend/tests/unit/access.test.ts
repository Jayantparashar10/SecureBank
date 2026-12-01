import { describe, expect, it } from "vitest";

import { decide, homeFor, navFor, ONBOARDING_PATHS, SIGN_IN_AGAIN } from "@/lib/session/access";

import { me } from "./helpers";

const customer = me();
const support = me({ role: "support" });
const manager = me({ role: "manager" });
const auditor = me({ role: "auditor" });
const onboarding = (step: keyof typeof ONBOARDING_PATHS | null) =>
  me({ auth_level: "onboarding", onboarding_step: step, user: { ...customer.user, status: "onboarding" } });

describe("homeFor", () => {
  it.each([
    [customer, "/dashboard"],
    [support, "/staff"],
    [manager, "/staff"],
    [auditor, "/audit"],
    [onboarding("verify_email"), "/onboarding/verify-email"],
    [onboarding("totp_setup"), "/onboarding/authenticator"],
    [onboarding("pin_setup"), "/onboarding/pin"],
    [onboarding("kyc"), "/onboarding/kyc"],
    [onboarding("kyc_pending"), "/onboarding/pending"],
    [onboarding(null), SIGN_IN_AGAIN], // KYC approved: sign in again for a full session
  ])("%#: %o → %s", (session, want) => {
    expect(homeFor(session)).toBe(want);
  });
});

describe("decide", () => {
  const cases: [string, ReturnType<typeof me> | null, string | null][] = [
    // Public pages: anyone, signed in or not.
    ["/", null, null],
    ["/login", null, null],
    ["/login", customer, null],
    ["/register", null, null],
    // No session on a protected page → sign in.
    ["/dashboard", null, "/login"],
    ["/staff/kyc", null, "/login"],
    ["/onboarding/pin", null, "/login"],
    // Customers: banking pages, notifications, settings; never staff or audit pages.
    ["/dashboard", customer, null],
    ["/accounts/0b6c2f0e-6a3e-4c9a-9f7e-2d1f8a7c4b11", customer, null],
    ["/transfer", customer, null],
    ["/settings/security", customer, null],
    ["/staff", customer, "/dashboard"],
    ["/staff/kyc", customer, "/dashboard"],
    ["/audit", customer, "/dashboard"],
    ["/onboarding/pin", customer, "/dashboard"],
    // Support: the console, not held transfers, not banking or audit.
    ["/staff/kyc/0b6c2f0e-6a3e-4c9a-9f7e-2d1f8a7c4b11", support, null],
    ["/staff/security-events", support, null],
    ["/staff/held-transfers", support, "/staff"],
    ["/dashboard", support, "/staff"],
    ["/audit", support, "/staff"],
    ["/notifications", support, null],
    ["/settings/sessions", support, null],
    // Managers also see held transfers.
    ["/staff/held-transfers", manager, null],
    // Auditors: audit log and security events only.
    ["/audit", auditor, null],
    ["/staff/security-events", auditor, null],
    ["/staff", auditor, "/audit"],
    ["/staff/kyc", auditor, "/audit"],
    ["/dashboard", auditor, "/audit"],
    // Onboarding: only the current step's page, never the bank.
    ["/onboarding/pin", onboarding("pin_setup"), null],
    ["/onboarding/kyc", onboarding("pin_setup"), "/onboarding/pin"], // no skipping ahead
    ["/onboarding/verify-email", onboarding("pin_setup"), "/onboarding/pin"], // no going back
    ["/dashboard", onboarding("kyc"), "/onboarding/kyc"],
    ["/settings/security", onboarding("kyc"), "/onboarding/kyc"],
    ["/onboarding/pending", onboarding(null), SIGN_IN_AGAIN],
    // Prefixes match whole segments only.
    ["/staffroom", customer, null],
    ["/auditing", null, null],
  ];
  it.each(cases)("%s as %o → %s", (path, session, redirect) => {
    expect(decide(path, session)).toEqual(redirect === null ? { allow: true } : { allow: false, redirect });
  });
});

describe("navFor", () => {
  it.each([customer, support, manager, auditor])("only links to pages the role may open (%#)", (session) => {
    for (const item of navFor(session.user.role)) {
      expect(decide(item.href, session), item.href).toEqual({ allow: true });
    }
  });

  it("shows held transfers to managers only", () => {
    expect(navFor("manager").map((i) => i.href)).toContain("/staff/held-transfers");
    expect(navFor("support").map((i) => i.href)).not.toContain("/staff/held-transfers");
  });
});
