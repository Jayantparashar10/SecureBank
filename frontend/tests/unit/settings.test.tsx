import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, cacheText, csrf, json, me, noContent, renderPage, routeFetch, type Sent } from "./helpers";

// Settings and security against a fake API.

const spies = vi.hoisted(() => ({ role: "customer" as "customer" | "support", endSession: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/settings/security" }));
vi.mock("@/lib/session/session", () => ({ useSession: () => ({ data: me({ role: spies.role }) }) }));
vi.mock("@/lib/session/end-session", () => ({ endSession: spies.endSession }));

beforeEach(() => {
  spies.role = "customer";
  spies.endSession.mockReset();
});

const profile = () =>
  json(200, { customer_id: "SB12345678", full_name: "Asha Rao", email_masked: "a***@example.com", mobile_masked: "XXXXXX3210", created_at: "2026-11-01T06:30:00Z" });
const base = (extra: Record<string, Response | Response[]> = {}) =>
  routeFetch({ "GET /api/me/profile": profile(), "GET /api/auth/csrf": csrf("t"), ...extra });
const load = () => import("@/app/(bank)/settings/security/page");
const section = (name: string) => screen.getByRole("region", { name });
const type = (scope: HTMLElement, label: string, value: string) =>
  fireEvent.change(within(scope).getByLabelText(label), { target: { value } });
const click = (scope: HTMLElement, name: string | RegExp) => fireEvent.click(within(scope).getByRole("button", { name }));
const posted = (sent: Sent[], path: string) => sent.filter((s) => s.method === "POST" && s.path === path).map((s) => JSON.parse(s.body || "{}"));
const value = (scope: HTMLElement, label: string) => (within(scope).getByLabelText(label) as HTMLInputElement).value;

describe("security settings", () => {
  it("shows the profile masked, and every section to a customer", async () => {
    base();
    await renderPage(load);
    expect(await screen.findByText("a***@example.com")).toBeTruthy();
    expect(screen.getByText("XXXXXX3210")).toBeTruthy();
    for (const name of ["Change password", "Change Transaction PIN", "Change email", "Recovery codes", "Freeze my account"]) {
      expect(screen.getByRole("region", { name })).toBeTruthy();
    }
  });

  it("shows staff only the password and recovery codes", async () => {
    spies.role = "support";
    base();
    await renderPage(load);
    await screen.findByText("a***@example.com");
    expect(screen.getByRole("region", { name: "Change password" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Recovery codes" })).toBeTruthy();
    for (const name of ["Change Transaction PIN", "Change email", "Freeze my account"]) {
      expect(screen.queryByRole("region", { name })).toBeNull();
    }
  });

  it("changes the password: emailed code first, then everything in one request, cleared after", async () => {
    const sent = base({
      "POST /api/me/otp": json(202, { challenge_id: "ch-1" }),
      "POST /api/me/password": [
        apiError(422, "validation_failed", "Some fields are invalid.", { fields: { current_password: "Your current password is incorrect." } }),
        noContent(),
      ],
    });
    const client = await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Change password");
    const fill = () => {
      type(s, "Current password", "old password 123");
      type(s, "New password", "a much longer passphrase");
      type(s, "Confirm new password", "a much longer passphrase");
      type(s, "Authenticator code", "123456");
      type(s, "Code from the email", "654321");
    };
    fill();
    click(s, "Change password");
    expect(await within(s).findByText("Send a code to your email first.")).toBeTruthy();
    expect(posted(sent, "/api/me/password")).toHaveLength(0);

    click(s, "Send code");
    expect(await within(s).findByText("Sent to a***@example.com. It works for 5 minutes.")).toBeTruthy();
    expect(posted(sent, "/api/me/otp")).toEqual([{ purpose: "change_password" }]);
    expect(within(s).getByRole("button", { name: /Send a new code \(\d:\d\d\)/ }).hasAttribute("disabled")).toBe(true);

    fill();
    click(s, "Change password");
    expect(await within(s).findByText("Your current password is incorrect.")).toBeTruthy();
    expect(value(s, "Authenticator code")).toBe(""); // codes cleared after each attempt
    expect(value(s, "Code from the email")).toBe("");

    fill();
    click(s, "Change password");
    expect(await within(s).findByText("Password changed. Any other signed-in sessions were ended.")).toBeTruthy();
    expect(posted(sent, "/api/me/password")[1]).toEqual({
      current_password: "old password 123",
      new_password: "a much longer passphrase",
      totp_code: "123456",
      challenge_id: "ch-1",
      otp: "654321",
    });
    expect(value(s, "New password")).toBe("");
    expect(cacheText(client)).not.toContain("passphrase");
  });

  it("checks the new password locally first", async () => {
    const sent = base({ "POST /api/me/otp": json(202, { challenge_id: "ch-1" }) });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Change password");
    type(s, "Current password", "x");
    type(s, "New password", "short");
    type(s, "Confirm new password", "different");
    click(s, "Change password");
    expect(await within(s).findByText("Use at least 10 characters.")).toBeTruthy();
    expect(within(s).getByText("The two passwords don't match.")).toBeTruthy();
    expect(posted(sent, "/api/me/password")).toHaveLength(0);
  });

  it("waits out the API's Retry-After before another code", async () => {
    base({
      "POST /api/me/otp": json(429, { error: { code: "rate_limited", message: "Too many attempts. Please wait and try again." }, request_id: "r" }, { "Retry-After": "45" }),
    });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Change password");
    click(s, "Send code");
    expect(await within(s).findByText("Too many attempts. Please wait and try again.")).toBeTruthy();
    expect(within(s).getByRole("button", { name: /Send code \(0:4[4-6]\)/ }).hasAttribute("disabled")).toBe(true);
  });

  it("changes the PIN and wipes the PIN and codes from the form at once", async () => {
    const sent = base({
      "POST /api/me/otp": json(202, { challenge_id: "ch-2" }),
      "POST /api/me/pin": apiError(422, "validation_failed", "Some fields are invalid.", { fields: { new_pin: "That PIN is too easy to guess." } }),
    });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Change Transaction PIN");
    click(s, "Send code");
    await within(s).findByText(/Sent to a\*\*\*@example\.com/);
    expect(posted(sent, "/api/me/otp")).toEqual([{ purpose: "change_pin" }]);
    type(s, "New PIN", "123456");
    type(s, "Confirm new PIN", "123456");
    type(s, "Authenticator code", "111111");
    type(s, "Code from the email", "222222");
    click(s, "Change PIN");
    expect(await within(s).findByText("That PIN is too easy to guess.")).toBeTruthy();
    expect(posted(sent, "/api/me/pin")).toEqual([{ new_pin: "123456", totp_code: "111111", challenge_id: "ch-2", otp: "222222" }]);
    for (const label of ["New PIN", "Confirm new PIN", "Authenticator code", "Code from the email"]) expect(value(s, label)).toBe("");
  });

  it("changes the email with a code to each address", async () => {
    const sent = base({
      "GET /api/me/profile": [profile(), json(200, { ...(await profile().json()), email_masked: "n***@example.org" })],
      "POST /api/me/email/start": json(202, { old_challenge_id: "old-1", new_challenge_id: "new-1" }),
      "POST /api/me/email/confirm": noContent(),
    });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Change email");
    type(s, "New email address", " new@example.org ");
    type(s, "Authenticator code", "123456");
    click(s, "Email me the codes");
    expect(await within(s).findByText("We sent one code to your current address and one to new@example.org.")).toBeTruthy();
    expect(posted(sent, "/api/me/email/start")).toEqual([{ new_email: "new@example.org", totp_code: "123456" }]);
    type(s, "Code sent to your current address", "111111");
    type(s, "Code sent to the new address", "222222");
    click(s, "Change email");
    expect(await within(s).findByText("Email address changed.")).toBeTruthy();
    expect(posted(sent, "/api/me/email/confirm")).toEqual([{ old_challenge_id: "old-1", old_otp: "111111", new_challenge_id: "new-1", new_otp: "222222" }]);
    await waitFor(() => expect(screen.getAllByText("n***@example.org").length).toBeGreaterThan(0));
  });

  it("goes back to the start when the new address is taken (409)", async () => {
    base({
      "POST /api/me/email/start": json(202, { old_challenge_id: "old-1", new_challenge_id: "new-1" }),
      "POST /api/me/email/confirm": apiError(409, "conflict", "That email address can't be used. Choose another."),
    });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Change email");
    type(s, "New email address", "taken@example.org");
    type(s, "Authenticator code", "123456");
    click(s, "Email me the codes");
    type(s, await within(s).findByLabelText("Code sent to your current address").then(() => "Code sent to your current address"), "111111");
    type(s, "Code sent to the new address", "222222");
    click(s, "Change email");
    expect(await within(s).findByText("That email address can't be used. Choose another.")).toBeTruthy();
    expect(within(s).getByLabelText("New email address")).toBeTruthy();
  });

  it("shows new recovery codes once, never caching them", async () => {
    base({ "POST /api/me/recovery-codes": json(200, { recovery_codes: ["aaaaa-bbbbb", "ccccc-ddddd"] }) });
    const client = await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Recovery codes");
    type(s, "Authenticator code", "123456");
    click(s, "Get new recovery codes");
    expect(await within(s).findByText("aaaaa-bbbbb")).toBeTruthy();
    expect(cacheText(client)).not.toContain("aaaaa-bbbbb");
    expect(within(s).getByRole("button", { name: "Done" }).hasAttribute("disabled")).toBe(true);
    fireEvent.click(within(s).getByLabelText("I have saved these codes somewhere safe."));
    click(s, "Done");
    expect(within(s).queryByText("aaaaa-bbbbb")).toBeNull();
  });

  it("freezes only after the tick and a code, then ends the session", async () => {
    const sent = base({ "POST /api/me/freeze": noContent() });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Freeze my account");
    type(s, "Authenticator code", "123456");
    click(s, "Freeze my account");
    expect(await within(s).findByText("Tick this to confirm.")).toBeTruthy();
    expect(posted(sent, "/api/me/freeze")).toHaveLength(0);
    fireEvent.click(within(s).getByLabelText(/only SecureBank staff can unfreeze/));
    type(s, "Authenticator code", "123456");
    click(s, "Freeze my account");
    await waitFor(() => expect(spies.endSession).toHaveBeenCalledWith("frozen"));
    expect(posted(sent, "/api/me/freeze")).toEqual([{ totp_code: "123456" }]);
  });

  it("a wrong freeze code doesn't sign out", async () => {
    base({ "POST /api/me/freeze": apiError(422, "validation_failed", "Some fields are invalid.", { fields: { totp_code: "That code is incorrect. Use the newest code from your app." } }) });
    await renderPage(load);
    await screen.findByText("a***@example.com");
    const s = section("Freeze my account");
    fireEvent.click(within(s).getByLabelText(/only SecureBank staff can unfreeze/));
    type(s, "Authenticator code", "000000");
    click(s, "Freeze my account");
    expect(await within(s).findByText("That code is incorrect. Use the newest code from your app.")).toBeTruthy();
    expect(spies.endSession).not.toHaveBeenCalled();
  });
});

describe("sessions and devices", () => {
  const loadSessions = () => import("@/app/(bank)/settings/sessions/page");
  const t = "2026-11-30T05:40:00Z";

  it("lists sessions, devices and history; ends another session and forgets a device", async () => {
    const sent = routeFetch({
      "GET /api/auth/csrf": csrf("t"),
      "GET /api/me/sessions": [
        json(200, [
          { id: "s-1", device_label: "Chrome on macOS", ip: "203.0.113.7", created_at: t, last_seen_at: t, current: true },
          { id: "s-2", device_label: "Safari on iOS", ip: "198.51.100.2", created_at: t, last_seen_at: t, current: false },
        ]),
        json(200, [{ id: "s-1", device_label: "Chrome on macOS", ip: "203.0.113.7", created_at: t, last_seen_at: t, current: true }]),
      ],
      "DELETE /api/me/sessions/s-2": noContent(),
      "GET /api/me/devices": [json(200, [{ id: "d-1", label: "Firefox on Linux", first_seen_at: t, last_seen_at: t }]), json(200, [])],
      "DELETE /api/me/devices/d-1": noContent(),
      "GET /api/me/login-history": [
        json(200, { items: [{ at: t, ip: "203.0.113.7", device_label: "Chrome on macOS", outcome: "bad_totp" }], next_cursor: "cur-1" }),
        json(200, { items: [{ at: t, ip: "203.0.113.7", device_label: "Chrome on macOS", outcome: "success" }], next_cursor: null }),
      ],
    });
    await renderPage(loadSessions);
    const sessions = await screen.findByRole("list", { name: "Sessions" });
    const [current, other] = within(sessions).getAllByRole("listitem");
    expect(current.textContent).toContain("(this session)");
    expect(within(current).getByRole("button", { name: "Sign out" })).toBeTruthy();
    fireEvent.click(within(other).getByRole("button", { name: "End session" }));
    await waitFor(() => expect(within(screen.getByRole("list", { name: "Sessions" })).getAllByRole("listitem")).toHaveLength(1));

    fireEvent.click(within(await screen.findByRole("list", { name: "Devices" })).getByRole("button", { name: "Forget" }));
    expect(await screen.findByText("No remembered devices.")).toBeTruthy();
    expect(sent.filter((s) => s.method === "DELETE").map((s) => s.path)).toEqual(["/api/me/sessions/s-2", "/api/me/devices/d-1"]);

    expect(screen.getByText("Wrong authenticator code")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Signed in")).toBeTruthy();
    expect(new URLSearchParams(sent.filter((s) => s.path === "/api/me/login-history")[1].query).get("cursor")).toBe("cur-1");
  });
});
