import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, cacheText, csrf, fakeFetch, json, me, noContent, renderPage } from "./helpers";

// The onboarding pages, against a fake API. The route guard (which moves
// the user once refreshSession re-reads the step) is tested in route-guard and access.

const spies = vi.hoisted(() => ({ refreshSession: vi.fn(), signOut: vi.fn(), push: vi.fn(), session: { data: undefined as unknown } }));

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: spies.push, replace: vi.fn() }), usePathname: () => "/" }));
vi.mock("@/lib/session/session", () => ({
  SESSION_KEY: ["auth", "me"],
  refreshSession: spies.refreshSession,
  useSession: () => spies.session,
}));
vi.mock("@/lib/session/sign-out", () => ({ signOut: spies.signOut }));

beforeEach(() => {
  spies.refreshSession.mockReset().mockResolvedValue(undefined);
  spies.signOut.mockReset();
  spies.push.mockReset();
  spies.session = { data: me({ auth_level: "onboarding", onboarding_step: "kyc_pending" }) };
});
afterEach(() => vi.useRealTimers());

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
const bodyOf = (s: { body: string }) => JSON.parse(s.body);

describe("register", () => {
  const load = () => import("@/app/(public)/register/page");
  beforeEach(() => {
    vi.stubEnv("NEXT_PUBLIC_TURNSTILE_SITE_KEY", "1x00000000000000000000AA");
    vi.doMock("@marsidev/react-turnstile", () => ({
      Turnstile: ({ onSuccess }: { onSuccess: (t: string) => void }) => (
        <button type="button" onClick={() => onSuccess("captcha-ok")}>
          Pass CAPTCHA
        </button>
      ),
    }));
  });

  function fill() {
    type("Full name", "Asha Rao");
    type("Email", "asha@example.com");
    type("Mobile number", "9876543210");
    type("Password", "correct horse battery");
  }

  it("checks the fields and the CAPTCHA before sending anything", async () => {
    const sent = fakeFetch();
    await renderPage(load);
    type("Mobile number", "12345");
    click("Create account");
    expect(await screen.findByText("Enter a 10-digit Indian mobile number.")).toBeTruthy();
    expect(screen.getByText("Complete the check above the button.")).toBeTruthy();
    expect(sent).toEqual([]);
  });

  it("registers, remembers the challenge and moves to email verification", async () => {
    const sent = fakeFetch(csrf("t1"), json(202, { challenge_id: "ch-1" }));
    let challenge: () => unknown = () => null;
    await renderPage(load, async () => {
      challenge = (await import("@/lib/onboarding/challenge")).sentChallenge;
    });
    fill();
    click("Pass CAPTCHA");
    click("Create account");

    await waitFor(() => expect(spies.push).toHaveBeenCalledWith("/onboarding/verify-email"));
    expect(sent[1]).toMatchObject({ method: "POST", path: "/api/auth/register", csrf: "t1" });
    expect(bodyOf(sent[1])).toEqual({
      full_name: "Asha Rao",
      email: "asha@example.com",
      mobile: "9876543210",
      password: "correct horse battery",
      captcha_token: "captcha-ok",
    });
    expect(challenge()).toMatchObject({ id: "ch-1" });
  });

  it("rotates the CSRF token after registering", async () => {
    const sent = fakeFetch(csrf("t1"), json(202, { challenge_id: "ch-1" }), csrf("t2"), noContent());
    await renderPage(load);
    fill();
    click("Pass CAPTCHA");
    click("Create account");
    await waitFor(() => expect(spies.push).toHaveBeenCalled());

    const { api } = await import("@/lib/api/client");
    await api.POST("/auth/logout");
    expect(sent.map((s) => s.path)).toEqual(["/api/auth/csrf", "/api/auth/register", "/api/auth/csrf", "/api/auth/logout"]);
    expect(sent[3].csrf).toBe("t2");
  });

  it("puts the API's field errors on the form and asks for a new CAPTCHA", async () => {
    const sent = fakeFetch(
      csrf("t1"),
      apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { password: "This password has appeared in a data breach. Choose a different one." },
      }),
    );
    await renderPage(load);
    fill();
    click("Pass CAPTCHA");
    click("Create account");

    expect(await screen.findByText("This password has appeared in a data breach. Choose a different one.")).toBeTruthy();
    expect((screen.getByLabelText("Email") as HTMLInputElement).value).toBe("asha@example.com");
    click("Create account"); // the used token was dropped
    expect(await screen.findByText("Complete the check above the button.")).toBeTruthy();
    expect(sent).toHaveLength(2);
    expect(spies.push).not.toHaveBeenCalled();
  });
});

describe("verify email", () => {
  const load = () => import("@/app/onboarding/verify-email/page");
  const withChallenge = async () => (await import("@/lib/onboarding/challenge")).rememberChallenge("ch-1");

  it("verifies the code, shows the customer ID, and continues on request", async () => {
    const sent = fakeFetch(csrf("t"), json(200, { customer_id: "SB24681357", next: "totp_setup" }));
    await renderPage(load, withChallenge);
    type("Code from the email", "123456");
    click("Verify");

    expect(await screen.findByText("SB24681357")).toBeTruthy();
    expect(bodyOf(sent[1])).toEqual({ challenge_id: "ch-1", otp: "123456" });
    expect(spies.refreshSession).not.toHaveBeenCalled(); // the ID stays on screen until Continue
    click("Continue");
    expect(spies.refreshSession).toHaveBeenCalledOnce();
  });

  it("clears the code after sending it and shows why it was refused", async () => {
    fakeFetch(csrf("t"), apiError(422, "validation_failed", "Some fields are invalid.", { fields: { otp: "That code is incorrect or has expired." } }));
    await renderPage(load, withChallenge);
    type("Code from the email", "111111");
    click("Verify");

    expect(await screen.findByText("That code is incorrect or has expired.")).toBeTruthy();
    expect((screen.getByLabelText("Code from the email") as HTMLInputElement).value).toBe("");
  });

  it("offers a code when it has none (a reload, or resuming by signing in)", async () => {
    const sent = fakeFetch(csrf("t"), json(202, { challenge_id: "ch-2" }), json(200, { customer_id: "SB24681357", next: "totp_setup" }));
    await renderPage(load);
    expect(screen.queryByLabelText("Code from the email")).toBeNull();
    click("Send a code");

    await screen.findByLabelText("Code from the email");
    type("Code from the email", "654321");
    expect(screen.getByRole("button", { name: "Send a new code" })).toHaveProperty("disabled", true);
    expect(screen.getByText(/Available in 1:0[01]/)).toBeTruthy();
    click("Verify");
    await screen.findByText("SB24681357");
    expect(bodyOf(sent[2])).toEqual({ challenge_id: "ch-2", otp: "654321" });
  });

  it("waits as long as the API says before the next code", async () => {
    const envelope = { error: { code: "rate_limited", message: "Too many requests. Try again later." }, request_id: "r-1" };
    fakeFetch(csrf("t"), json(429, envelope, { "Retry-After": "42" }));
    await renderPage(load);
    click("Send a code");

    expect(await screen.findByText("Too many requests. Try again later.")).toBeTruthy();
    expect(screen.getByText(/Available in 0:4[123]/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Send a code" })).toHaveProperty("disabled", true);
  });

  it("asks for a new code once the old one is locked", async () => {
    fakeFetch(csrf("t"), apiError(423, "locked", "Too many wrong codes. Request a new code."));
    await renderPage(load, withChallenge);
    type("Code from the email", "111111");
    click("Verify");

    expect(await screen.findByText("Too many wrong codes. Request a new code.")).toBeTruthy();
    expect(screen.queryByLabelText("Code from the email")).toBeNull();
  });
});

describe("authenticator", () => {
  const load = () => import("@/app/onboarding/authenticator/page");
  const codes = Array.from({ length: 10 }, (_, i) => `code${i}-abcde`);

  async function enrol() {
    const sent = fakeFetch(
      csrf("t"),
      json(200, { qr_png_base64: "UVJDT0RF", manual_key: "JBSWY3DPEHPK3PXP" }),
      json(200, { recovery_codes: codes }),
    );
    const client = await renderPage(load);
    click("Show QR code");
    const img = (await screen.findByRole("img")) as HTMLImageElement;
    return { sent, client, img };
  }

  it("shows the QR code and key, confirms a code, then the recovery codes", async () => {
    const { sent, client, img } = await enrol();
    expect(img.getAttribute("src")).toBe("data:image/png;base64,UVJDT0RF");
    expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeTruthy();

    type("6-digit code from the app", "246810");
    click("Confirm");
    const list = await screen.findByRole("list", { name: "Recovery codes" });
    expect(list.textContent).toContain("code9-abcde");
    expect(bodyOf(sent[2])).toEqual({ code: "246810" });
    expect(screen.queryByText("JBSWY3DPEHPK3PXP")).toBeNull(); // the codes screen replaces the QR screen

    // Neither the secret nor the codes are cached anywhere.
    expect(cacheText(client)).not.toContain("JBSWY3DPEHPK3PXP");
    expect(cacheText(client)).not.toContain("code9-abcde");
  });

  it("needs 'I have saved these' before continuing", async () => {
    await enrol();
    type("6-digit code from the app", "246810");
    click("Confirm");
    await screen.findByRole("list", { name: "Recovery codes" });

    const next = screen.getByRole("button", { name: "Continue" });
    expect(next).toHaveProperty("disabled", true);
    fireEvent.click(next);
    expect(spies.refreshSession).not.toHaveBeenCalled();
    fireEvent.click(screen.getByLabelText("I have saved these codes somewhere safe."));
    expect(next).toHaveProperty("disabled", false);
    fireEvent.click(next);
    expect(spies.refreshSession).toHaveBeenCalledOnce();
  });

  it("downloads the codes as a text file", async () => {
    await enrol();
    type("6-digit code from the app", "246810");
    click("Confirm");
    await screen.findByRole("list", { name: "Recovery codes" });

    let blob: Blob | undefined;
    URL.createObjectURL = vi.fn((b: Blob) => ((blob = b), "blob:x"));
    URL.revokeObjectURL = vi.fn();
    const clicked = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      expect(this.download).toBe("securebank-recovery-codes.txt");
    });
    click("Download .txt");

    expect(clicked).toHaveBeenCalledOnce();
    const text = await blob!.text();
    for (const c of codes) expect(text).toContain(c);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:x");
  });

  it("shows a wrong code on the field", async () => {
    fakeFetch(
      csrf("t"),
      json(200, { qr_png_base64: "UVJDT0RF", manual_key: "JBSWY3DPEHPK3PXP" }),
      apiError(422, "validation_failed", "Some fields are invalid.", { fields: { code: "That code is incorrect." } }),
    );
    await renderPage(load);
    click("Show QR code");
    await screen.findByRole("img");
    type("6-digit code from the app", "000000");
    click("Confirm");
    expect(await screen.findByText("That code is incorrect.")).toBeTruthy();
  });
});

describe("PIN", () => {
  const load = () => import("@/app/onboarding/pin/page");

  it("checks that both PINs match before sending", async () => {
    const sent = fakeFetch();
    await renderPage(load);
    type("PIN", "482915");
    type("Confirm PIN", "482916");
    click("Set PIN");
    expect(await screen.findByText("The two PINs don't match.")).toBeTruthy();
    expect(sent).toEqual([]);
  });

  it("sends the PIN, clears it at once, and moves on", async () => {
    const sent = fakeFetch(csrf("t"), noContent());
    const client = await renderPage(load);
    type("PIN", "482915");
    type("Confirm PIN", "482915");
    click("Set PIN");

    await waitFor(() => expect(spies.refreshSession).toHaveBeenCalledOnce());
    expect(bodyOf(sent[1])).toEqual({ pin: "482915", pin_confirm: "482915" });
    expect((screen.getByLabelText("PIN") as HTMLInputElement).value).toBe("");
    expect((screen.getByLabelText("Confirm PIN") as HTMLInputElement).value).toBe("");
    expect(cacheText(client)).not.toContain("482915");
  });

  it("masks the inputs and keeps them out of autofill", async () => {
    fakeFetch();
    await renderPage(load);
    for (const label of ["PIN", "Confirm PIN"]) {
      const input = screen.getByLabelText(label) as HTMLInputElement;
      expect(input.type).toBe("password");
      expect(input.autocomplete).toBe("off");
      expect(input.inputMode).toBe("numeric");
    }
  });

  it("shows a weak-PIN refusal on the field, with the inputs empty", async () => {
    fakeFetch(
      csrf("t"),
      apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { pin: "This PIN is too easy to guess. Avoid repeated or sequential digits and your mobile number." },
      }),
    );
    await renderPage(load);
    type("PIN", "123456");
    type("Confirm PIN", "123456");
    click("Set PIN");
    expect(await screen.findByText(/This PIN is too easy to guess/)).toBeTruthy();
    expect((screen.getByLabelText("PIN") as HTMLInputElement).value).toBe("");
    expect(spies.refreshSession).not.toHaveBeenCalled();
  });
});

describe("KYC upload", () => {
  const load = () => import("@/app/onboarding/kyc/page");
  const status = (over: object = {}) => json(200, { step: "kyc", kyc_status: "none", ...over });
  const pick = (file: File) => fireEvent.change(screen.getByLabelText("File"), { target: { files: [file] } });

  it("states that only sample documents belong here", async () => {
    fakeFetch(status());
    await renderPage(load);
    expect(screen.getByRole("note").textContent).toContain("upload a sample document, never a real ID");
  });

  it("refuses other file types and files over 4 MB without uploading", async () => {
    const sent = fakeFetch(status());
    await renderPage(load);
    await waitFor(() => expect(sent).toHaveLength(1));
    fireEvent.change(screen.getByLabelText("Document type"), { target: { value: "passport" } });

    pick(new File(["hello"], "notes.txt", { type: "text/plain" }));
    click("Upload");
    expect(await screen.findByText("Upload a PDF, JPEG or PNG file.")).toBeTruthy();

    pick(new File([new Uint8Array((4 << 20) + 1)], "big.pdf", { type: "application/pdf" }));
    click("Upload");
    expect(await screen.findByText("The file is larger than 4 MB.")).toBeTruthy();
    expect(sent).toHaveLength(1);
  });

  it("uploads the document as multipart without the local file name", async () => {
    const sent = fakeFetch(status(), csrf("t"), json(202, { kyc_status: "pending" }));
    await renderPage(load);
    fireEvent.change(screen.getByLabelText("Document type"), { target: { value: "passport" } });
    pick(new File(["%PDF-1.4 sample"], "C:\\Users\\asha\\passport-scan.pdf", { type: "application/pdf" }));
    click("Upload");

    await waitFor(() => expect(spies.refreshSession).toHaveBeenCalledOnce());
    expect(sent[2]).toMatchObject({ method: "POST", path: "/api/onboarding/kyc", csrf: "t" });
    expect(sent[2].body).toMatch(/name="doc_type"\r\n\r\npassport/);
    expect(sent[2].body).toContain('filename="document"');
    expect(sent[2].body).toContain("%PDF-1.4 sample");
    expect(sent[2].body).not.toContain("passport-scan");
  });

  it("shows why the last document was rejected, as text", async () => {
    fakeFetch(status({ kyc_status: "rejected", reject_reason: "Blurry <b>photo</b>" }));
    await renderPage(load);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Reason: Blurry <b>photo</b>");
    expect(alert.querySelector("b")).toBeNull();
  });
});

describe("pending", () => {
  const load = () => import("@/app/onboarding/pending/page");
  const status = (step: string, kyc_status: string) => json(200, { step, kyc_status });

  it("checks the review every 30 seconds", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
    const sent = fakeFetch(status("kyc_pending", "pending"), status("kyc_pending", "pending"));
    await renderPage(load);
    await act(() => vi.advanceTimersByTimeAsync(100));
    expect(sent).toHaveLength(1);
    expect(screen.getByRole("heading", { name: "Verification pending" })).toBeTruthy();

    await act(() => vi.advanceTimersByTimeAsync(29_000));
    expect(sent).toHaveLength(1);
    await act(() => vi.advanceTimersByTimeAsync(1_000));
    expect(sent).toHaveLength(2);
    expect(sent.every((s) => s.path === "/api/onboarding/status")).toBe(true);
  });

  it("after approval, asks the customer to sign in again", async () => {
    spies.session = { data: me({ auth_level: "onboarding", onboarding_step: null }) };
    fakeFetch(status("done", "approved"));
    await renderPage(load);
    expect(await screen.findByRole("heading", { name: "Your account is open" })).toBeTruthy();
    expect(screen.getByText("SB12345678")).toBeTruthy();
    click("Sign in");
    expect(spies.signOut).toHaveBeenCalledWith("approved");
  });

  it("after a rejection, re-reads the session so the guard returns to the upload page", async () => {
    fakeFetch(json(200, { step: "kyc", kyc_status: "rejected", reject_reason: "Blurry" }));
    await renderPage(load);
    await waitFor(() => expect(spies.refreshSession).toHaveBeenCalledOnce());
  });
});
