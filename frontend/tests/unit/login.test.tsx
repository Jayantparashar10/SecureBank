import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, csrf, fakeFetch, json, me, noContent, renderPage } from "./helpers";

// The sign-in screens against a fake API.

const spies = vi.hoisted(() => ({ push: vi.fn(), replace: vi.fn(), endSession: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: spies.push, replace: spies.replace }), usePathname: () => "/login" }));
vi.mock("@/lib/session/end-session", () => ({ endSession: spies.endSession }));
vi.mock("@marsidev/react-turnstile", () => ({
  Turnstile: ({ onSuccess }: { onSuccess: (t: string) => void }) => (
    <button type="button" onClick={() => onSuccess("captcha-ok")}>
      Pass CAPTCHA
    </button>
  ),
}));

beforeEach(() => {
  spies.push.mockReset();
  spies.replace.mockReset();
  spies.endSession.mockReset();
  vi.stubEnv("NEXT_PUBLIC_TURNSTILE_SITE_KEY", "1x00000000000000000000AA");
});
afterEach(() => vi.useRealTimers());

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
const bodyOf = (s: { body: string }) => JSON.parse(s.body);
const GENERIC = "Invalid Customer ID or password.";
const secondFactor = (over: object = {}) =>
  json(200, {
    user: { customer_id: "SB12345678", full_name: "Asha Rao", role: "customer", status: "active" },
    previous_login: { at: "2026-11-29T04:00:00Z", ip: "203.0.113.7" },
    new_device: false,
    ...over,
  });

type SignIn = typeof import("@/lib/session/sign-in");

describe("login form", () => {
  let signIn: SignIn;
  const load = async () => ({ default: (await import("@/app/(public)/login/LoginForm")).LoginForm });
  const setup = async () => {
    signIn = await import("@/lib/session/sign-in");
  };
  function fill(id = "SB12345678", password = "correct horse battery") {
    type("Customer ID", id);
    type("Password", password);
  }

  it("checks the customer ID before sending, and accepts lower case", async () => {
    const sent = fakeFetch(csrf("t"), json(200, { next: "totp" }));
    await renderPage(load, setup);
    fill("SB123");
    click("Sign in");
    expect(await screen.findByText("Your customer ID is SB followed by 8 digits.")).toBeTruthy();
    expect(sent).toEqual([]);

    fill(" sb12345678 ");
    click("Sign in");
    await waitFor(() => expect(spies.push).toHaveBeenCalledWith("/login/verify"));
    expect(bodyOf(sent[1])).toEqual({ customer_id: "SB12345678", password: "correct horse battery" });
  });

  it("shows the API's one generic message for a wrong ID or password, and doesn't sign out", async () => {
    fakeFetch(csrf("t"), apiError(401, "unauthenticated", GENERIC));
    await renderPage(load, setup);
    fill();
    click("Sign in");
    expect((await screen.findByRole("alert")).textContent).toContain(GENERIC);
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("");
    expect(screen.queryByRole("button", { name: "Pass CAPTCHA" })).toBeNull();
    expect(spies.endSession).not.toHaveBeenCalled(); // a sign-in 401 isn't "signed out"
  });

  it("shows the CAPTCHA once the API asks for it, and sends its token", async () => {
    const sent = fakeFetch(csrf("t"), apiError(401, "captcha_required", GENERIC), json(200, { next: "totp" }));
    await renderPage(load, setup);
    fill();
    click("Sign in");
    expect((await screen.findByRole("alert")).textContent).toContain(GENERIC);

    type("Password", "correct horse battery");
    click("Sign in");
    expect(await screen.findByText("Complete the check above the button.")).toBeTruthy();
    expect(sent).toHaveLength(2);

    click("Pass CAPTCHA");
    type("Password", "correct horse battery");
    click("Sign in");
    await waitFor(() => expect(spies.push).toHaveBeenCalledWith("/login/verify"));
    expect(bodyOf(sent[2]).captcha_token).toBe("captcha-ok");
  });

  it("needs a new CAPTCHA after each refused attempt (a token works once)", async () => {
    const sent = fakeFetch(csrf("t"), apiError(401, "captcha_required", GENERIC), apiError(401, "captcha_required", GENERIC));
    await renderPage(load, setup);
    fill();
    click("Sign in");
    await screen.findByRole("button", { name: "Pass CAPTCHA" });
    click("Pass CAPTCHA");
    type("Password", "correct horse battery");
    click("Sign in");
    await waitFor(() => expect(sent).toHaveLength(3));
    expect(bodyOf(sent[2]).captcha_token).toBe("captcha-ok");

    type("Password", "correct horse battery");
    click("Sign in");
    expect(await screen.findByText("Complete the check above the button.")).toBeTruthy();
    expect(sent).toHaveLength(3);
  });

  it("shows when a locked ID unlocks", async () => {
    fakeFetch(csrf("t"), apiError(423, "locked", "Too many failed sign-in attempts. Try again after 30 Nov 2026, 3:45 PM IST."));
    await renderPage(load, setup);
    fill();
    click("Sign in");
    expect((await screen.findByRole("alert")).textContent).toContain("Try again after 30 Nov 2026, 3:45 PM IST.");
  });

  it("moves to the second step, with a new CSRF token for it", async () => {
    const sent = fakeFetch(csrf("t1"), json(200, { next: "totp" }), csrf("t2"), noContent());
    await renderPage(load, setup);
    fill();
    click("Sign in");
    await waitFor(() => expect(spies.push).toHaveBeenCalledWith("/login/verify"));
    expect(signIn.pendingSignIn()).toEqual({ next: "totp" });

    const { api } = await import("@/lib/api/client");
    await api.POST("/auth/logout");
    expect(sent[3].csrf).toBe("t2");
  });

  it("starts a re-enrolment with the emailed challenge", async () => {
    fakeFetch(csrf("t"), json(200, { next: "totp_enroll", challenge_id: "ch-9" }));
    await renderPage(load, setup);
    fill();
    click("Sign in");
    await waitFor(() => expect(spies.push).toHaveBeenCalledWith("/login/verify"));
    expect(signIn.pendingSignIn()).toEqual({ next: "totp_enroll", challengeId: "ch-9" });
  });

  it("resumes onboarding at its step", async () => {
    fakeFetch(csrf("t"), json(200, { next: "onboarding" }), json(200, me({ auth_level: "onboarding", onboarding_step: "pin_setup" })));
    await renderPage(load, setup);
    fill();
    click("Sign in");
    await waitFor(() => expect(spies.replace).toHaveBeenCalledWith("/onboarding/pin"));
    expect(spies.push).not.toHaveBeenCalled();
  });
});

describe("second step", () => {
  let signIn: SignIn;
  const load = () => import("@/app/(public)/login/verify/page");
  const pending = (p: import("@/lib/session/sign-in").PendingSignIn | null) => async () => {
    signIn = await import("@/lib/session/sign-in");
    signIn.setPendingSignIn(p);
  };
  const enterCode = (label: string, code: string) => fireEvent.change(screen.getByLabelText(label), { target: { value: code } });

  it("goes back to /login without a sign-in in progress", async () => {
    fakeFetch();
    await renderPage(load, pending(null));
    await waitFor(() => expect(spies.replace).toHaveBeenCalledWith("/login"));
  });

  it("checks the authenticator code, then routes by role and keeps the sign-in notice", async () => {
    const sent = fakeFetch(csrf("t"), secondFactor({ new_device: true }), json(200, me({ role: "manager" })), csrf("t2"), noContent());
    await renderPage(load, pending({ next: "totp" }));
    const input = screen.getByLabelText("Authenticator code") as HTMLInputElement;
    expect(input.autocomplete).toBe("one-time-code");
    expect(input.inputMode).toBe("numeric");
    enterCode("Authenticator code", "246810");
    click("Verify");

    await waitFor(() => expect(spies.replace).toHaveBeenCalledWith("/staff"));
    expect(sent[1]).toMatchObject({ method: "POST", path: "/api/auth/login/totp" });
    expect(bodyOf(sent[1])).toEqual({ code: "246810" });
    expect(sent[2].path).toBe("/api/auth/me");
    expect(signIn.signInNotice()).toEqual({ newDevice: true });
    expect(signIn.pendingSignIn()).toBeNull();

    // The second factor rotated the CSRF token: the next write fetches the new one.
    const { api } = await import("@/lib/api/client");
    await api.POST("/auth/logout");
    expect(sent[3].path).toBe("/api/auth/csrf");
    expect(sent[4].csrf).toBe("t2");
  });

  it("takes a recovery code instead", async () => {
    const sent = fakeFetch(csrf("t"), secondFactor(), json(200, me()));
    await renderPage(load, pending({ next: "totp" }));
    click("Use a recovery code");
    type("Recovery code", "abcde-fghij");
    click("Verify");
    await waitFor(() => expect(spies.replace).toHaveBeenCalledWith("/dashboard"));
    expect(bodyOf(sent[1])).toEqual({ recovery_code: "abcde-fghij" });
  });

  it("shows a used recovery code's refusal and clears the field", async () => {
    fakeFetch(
      csrf("t"),
      apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { recovery_code: "That recovery code is incorrect or already used." },
      }),
    );
    await renderPage(load, pending({ next: "totp" }));
    click("Use a recovery code");
    type("Recovery code", "abcde-fghij");
    click("Verify");
    expect(await screen.findByText("That recovery code is incorrect or already used.")).toBeTruthy();
    expect((screen.getByLabelText("Recovery code") as HTMLInputElement).value).toBe("");
  });

  it("checks the code's format before sending", async () => {
    const sent = fakeFetch();
    await renderPage(load, pending({ next: "totp" }));
    enterCode("Authenticator code", "123");
    click("Verify");
    expect(await screen.findByText("Enter the 6-digit code.")).toBeTruthy();
    expect(sent).toEqual([]);
  });

  it("offers to start again once the sign-in has ended", async () => {
    fakeFetch(csrf("t"), apiError(423, "locked", "Too many failed sign-in attempts. Try again after 30 Nov 2026, 3:45 PM IST."));
    await renderPage(load, pending({ next: "totp" }));
    enterCode("Authenticator code", "000000");
    click("Verify");
    expect((await screen.findByRole("alert")).textContent).toContain("Try again after");
    expect(screen.getAllByRole("link", { name: "Sign in again" })[0].getAttribute("href")).toBe("/login");
    expect(screen.queryByRole("button", { name: "Verify" })).toBeNull();
    expect(signIn.pendingSignIn()).toBeNull();
  });

  it("re-enrols: email code, authenticator setup, then the sign-in completes", async () => {
    const sent = fakeFetch(
      csrf("t1"),
      json(200, { next: "totp_setup" }),
      json(200, { qr_png_base64: "UVJDT0RF", manual_key: "JBSWY3DPEHPK3PXP" }),
      json(200, {
        recovery_codes: Array.from({ length: 10 }, (_, i) => `code${i}-abcde`),
        sign_in: { user: { customer_id: "SB12345678", full_name: "Asha Rao", role: "customer", status: "active" }, previous_login: null, new_device: true },
      }),
      json(200, me()),
    );
    await renderPage(load, pending({ next: "totp_enroll", challengeId: "ch-9" }));
    enterCode("Code from the email", "135790");
    click("Continue");

    await screen.findByRole("button", { name: "Show QR code" });
    expect(bodyOf(sent[1])).toEqual({ challenge_id: "ch-9", otp: "135790" });
    click("Show QR code");
    await screen.findByRole("img");
    type("6-digit code from the app", "246810");
    click("Confirm");
    await screen.findByRole("list", { name: "Recovery codes" });
    expect(spies.replace).not.toHaveBeenCalled(); // not before the codes are saved

    fireEvent.click(screen.getByLabelText("I have saved these codes somewhere safe."));
    click("Continue");
    await waitFor(() => expect(spies.replace).toHaveBeenCalledWith("/dashboard"));
    expect(signIn.signInNotice()).toEqual({ newDevice: true });
  });
});

describe("sign-in notices", () => {
  const load = (name: "NewDeviceNotice" | "PreviousSignIn") => async () => ({
    default: (await import("@/components/bank/SignInNotice"))[name],
  });
  const after = (over: object) => async () => {
    fakeFetch(json(200, me()));
    const signIn = await import("@/lib/session/sign-in");
    const body = await secondFactor(over).json();
    await signIn.finishSignIn({ replace: vi.fn() } as never, body);
  };
  const withMe = (over: Parameters<typeof me>[0]) => async () => {
    fakeFetch(json(200, me(over)));
    const { fetchSession } = await import("@/lib/session/session");
    await fetchSession();
  };

  it("tells about a new device once, for a while", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await renderPage(load("NewDeviceNotice"), after({ new_device: true }));
    expect(screen.getByRole("status").textContent).toBe("New device: we've emailed you about this sign-in.");
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(screen.queryByRole("status")).toBeNull();

    // Shown once: the next page load doesn't repeat it.
    const { signInNotice } = await import("@/lib/session/sign-in");
    expect(signInNotice()).toBeNull();
  });

  it("can be dismissed", async () => {
    await renderPage(load("NewDeviceNotice"), after({ new_device: true }));
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("says nothing for a known device", async () => {
    await renderPage(load("NewDeviceNotice"), after({ new_device: false }));
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("shows the previous sign-in from the session", async () => {
    await renderPage(load("PreviousSignIn"), withMe({ previous_login: { at: "2026-11-29T04:00:00Z", ip: "203.0.113.7" } }));
    const line = screen.getByText(/Last sign-in:/).textContent!;
    expect(line).toContain("29 Nov 2026");
    expect(line).toContain("9:30");
    expect(line).toContain("IST from 203.0.113.7");
  });

  it("welcomes a first sign-in, and shows nothing during onboarding", async () => {
    await renderPage(load("PreviousSignIn"), withMe({}));
    expect(screen.getByText("Welcome! This is your first sign-in.")).toBeTruthy();
    cleanup();
    await renderPage(load("PreviousSignIn"), withMe({ auth_level: "onboarding", onboarding_step: "pin_setup" }));
    expect(document.body.textContent).toBe("");
  });
});
