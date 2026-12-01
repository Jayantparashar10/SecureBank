import type { components } from "@/lib/api/schema";

// Where each kind of session may go. Convenience only: the API enforces the
// same rules.

type Me = components["schemas"]["Me"];
type Role = components["schemas"]["Role"];
type OnboardingStep = components["schemas"]["OnboardingStep"];

export const ONBOARDING_PATHS: Record<OnboardingStep, string> = {
  verify_email: "/onboarding/verify-email",
  totp_setup: "/onboarding/authenticator",
  pin_setup: "/onboarding/pin",
  kyc: "/onboarding/kyc",
  kyc_pending: "/onboarding/pending",
};

// An onboarding session whose user has finished onboarding (KYC approved)
// can't reach the bank screens until the customer signs in again.
export const SIGN_IN_AGAIN = "/login?reason=approved";

const ROLE_HOMES: Record<Role, string> = {
  customer: "/dashboard",
  support: "/staff",
  manager: "/staff",
  auditor: "/audit",
};

type Rule = { prefix: string; level: "onboarding" | "full"; roles?: Role[] };

// Anything unlisted is public.
const RULES: Rule[] = [
  { prefix: "/onboarding", level: "onboarding" },
  { prefix: "/dashboard", level: "full", roles: ["customer"] },
  { prefix: "/accounts", level: "full", roles: ["customer"] },
  { prefix: "/payees", level: "full", roles: ["customer"] },
  { prefix: "/transfer", level: "full", roles: ["customer"] },
  { prefix: "/notifications", level: "full" },
  { prefix: "/settings", level: "full" },
  { prefix: "/staff", level: "full", roles: ["support", "manager"] },
  { prefix: "/staff/held-transfers", level: "full", roles: ["manager"] },
  { prefix: "/staff/security-events", level: "full", roles: ["support", "manager", "auditor"] },
  { prefix: "/audit", level: "full", roles: ["auditor"] },
];

// Longest prefix first, so /staff/held-transfers wins over /staff.
const BY_LENGTH = [...RULES].sort((a, b) => b.prefix.length - a.prefix.length);

function ruleFor(pathname: string): Rule | undefined {
  return BY_LENGTH.find((r) => pathname === r.prefix || pathname.startsWith(r.prefix + "/"));
}

// homeFor is where a session belongs: its onboarding step, or its role's home.
export function homeFor(me: Me): string {
  if (me.auth_level === "onboarding") {
    return me.onboarding_step ? ONBOARDING_PATHS[me.onboarding_step] : SIGN_IN_AGAIN;
  }
  if (me.auth_level === "full") return ROLE_HOMES[me.user.role];
  return "/login";
}

export type Decision = { allow: true } | { allow: false; redirect: string };

// decide says whether this session (null: none) may see pathname, and where
// to send it if not. Onboarding pages must also match the current step, so
// steps can't be skipped or repeated from the UI.
export function decide(pathname: string, me: Me | null): Decision {
  const rule = ruleFor(pathname);
  if (!rule) return { allow: true };
  if (!me) return { allow: false, redirect: "/login" };

  const home = homeFor(me);
  if (me.auth_level !== rule.level) return { allow: false, redirect: home };
  if (rule.level === "onboarding" && pathname !== home) return { allow: false, redirect: home };
  if (rule.roles && !rule.roles.includes(me.user.role)) return { allow: false, redirect: home };
  return { allow: true };
}

export type NavItem = { href: string; label: string };

const NAV: Record<Role, NavItem[]> = {
  customer: [
    { href: "/dashboard", label: "Dashboard" },
    { href: "/payees", label: "Payees" },
    { href: "/transfer", label: "Send money" },
    { href: "/notifications", label: "Notifications" },
    { href: "/settings/security", label: "Settings" },
  ],
  support: [
    { href: "/staff", label: "Overview" },
    { href: "/staff/kyc", label: "KYC" },
    { href: "/staff/customers", label: "Customers" },
    { href: "/staff/requests", label: "Requests" },
    { href: "/staff/security-events", label: "Security events" },
    { href: "/notifications", label: "Notifications" },
    { href: "/settings/security", label: "Settings" },
  ],
  manager: [
    { href: "/staff", label: "Overview" },
    { href: "/staff/kyc", label: "KYC" },
    { href: "/staff/customers", label: "Customers" },
    { href: "/staff/requests", label: "Requests" },
    { href: "/staff/held-transfers", label: "Held transfers" },
    { href: "/staff/security-events", label: "Security events" },
    { href: "/notifications", label: "Notifications" },
    { href: "/settings/security", label: "Settings" },
  ],
  auditor: [
    { href: "/audit", label: "Audit log" },
    { href: "/staff/security-events", label: "Security events" },
    { href: "/notifications", label: "Notifications" },
    { href: "/settings/security", label: "Settings" },
  ],
};

export function navFor(role: Role): NavItem[] {
  return NAV[role];
}
