import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { apiError, cacheText, csrf, json, noContent, renderPage, routeFetch } from "./helpers";

// Payee list, add (lookup → name + nickname → code), confirm later, remove,
// and the transfer screen's payee choice.

vi.mock("next/navigation", () => ({ usePathname: () => "/payees" }));

const inMin = (m: number) => new Date(Date.now() + m * 60_000).toISOString();
const payee = (over: object = {}) => ({
  id: "p-1",
  nickname: "Kiran rent",
  display_name_masked: "K**** Rao",
  masked_number: "XXXXXXXX9012",
  status: "active",
  active_at: inMin(-30),
  ...over,
});
const load = () => import("@/app/(bank)/payees/page");
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
const bodyOf = (sent: { method: string; path: string; body: string }[], method: string, path: string) =>
  JSON.parse(sent.find((s) => s.method === method && s.path === path)!.body);

describe("payee list", () => {
  it("shows each payee's state, with a live countdown while cooling, names as text", async () => {
    routeFetch({
      "GET /api/payees": json(200, [
        payee({ nickname: "Mom" }),
        payee({ id: "p-2", nickname: "<b>Ravi</b>", status: "cooling", active_at: inMin(5) }),
        payee({ id: "p-3", nickname: "Flat 4B", status: "pending_otp", active_at: null }),
      ]),
    });
    await renderPage(load);
    const list = await screen.findByRole("list", { name: "Your payees" });
    const [mom, ravi, flat] = within(list).getAllByRole("listitem");
    expect(within(mom).getByText("active")).toBeTruthy();
    expect(within(mom).getByText("XXXXXXXX9012")).toBeTruthy();
    expect(within(ravi).getByText("<b>Ravi</b>")).toBeTruthy(); // literal text, never markup
    expect(within(ravi).getByText(/^Can be paid in [45]:[0-5][0-9]$/)).toBeTruthy();
    expect(within(flat).getByText("Not confirmed")).toBeTruthy();
    expect(within(flat).getByRole("button", { name: "Confirm" })).toBeTruthy();
    expect(within(mom).queryByRole("button", { name: "Confirm" })).toBeNull();
  });

  it("reads the list again when a cooling payee's wait is over", async () => {
    const sent = routeFetch({
      "GET /api/payees": [
        json(200, [payee({ status: "cooling", active_at: new Date(Date.now() + 500).toISOString() })]),
        json(200, [payee()]),
      ],
    });
    await renderPage(load);
    await screen.findByText(/Can be paid in/);
    await waitFor(() => expect(screen.getByText("active")).toBeTruthy(), { timeout: 4000 });
    expect(sent.filter((s) => s.path === "/api/payees")).toHaveLength(2);
  });

  it("removes a payee after asking", async () => {
    const sent = routeFetch({
      "GET /api/payees": [json(200, [payee()]), json(200, [])],
      "GET /api/auth/csrf": csrf("t"),
      "DELETE /api/payees/p-1": noContent(),
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText("Remove Kiran rent?")).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    expect(await screen.findByText("You haven't added any payees yet.")).toBeTruthy();
    expect(sent.some((s) => s.method === "DELETE" && s.path === "/api/payees/p-1")).toBe(true);
  });

  it("does nothing when removal is cancelled", async () => {
    const sent = routeFetch({ "GET /api/payees": json(200, [payee()]) });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Keep" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(sent.some((s) => s.method === "DELETE")).toBe(false);
  });
});

describe("add payee", () => {
  const found = () => json(200, { display_name_masked: "R**** Sharma", lookup_token: "tok-1" });
  const added = () => json(201, { payee_id: "p-new", status: "pending_otp", challenge_id: "ch-1" });

  it("looks up, shows the masked name, adds with a nickname and confirms with the code", async () => {
    const sent = routeFetch({
      "GET /api/payees": json(200, []),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/payees/lookup": found(),
      "POST /api/payees": added(),
      "POST /api/payees/p-new/verify": json(200, { status: "cooling", active_at: "2026-11-30T05:40:00Z" }),
    });
    const client = await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Add payee" }));

    type("Handle or account number", "  ravi0427@securebank ");
    click("Look up");
    expect(await screen.findByText("R**** Sharma")).toBeTruthy();
    expect(bodyOf(sent, "POST", "/api/payees/lookup")).toEqual({ handle_or_account: "ravi0427@securebank" });

    type("Nickname", "Ravi <3");
    click("Add and email me a code");
    expect(await screen.findByText("Use 1 to 30 letters, digits or spaces.")).toBeTruthy();
    type("Nickname", "Ravi");
    click("Add and email me a code");
    expect(await screen.findByText("Confirm Ravi")).toBeTruthy();
    expect(bodyOf(sent, "POST", "/api/payees")).toEqual({ lookup_token: "tok-1", nickname: "Ravi" });
    expect(screen.getByRole("button", { name: /Send a new code \(\d:\d\d\)/ }).hasAttribute("disabled")).toBe(true);

    type("Code from the email", "135790");
    click("Confirm payee");
    expect(await screen.findByText("Payee added")).toBeTruthy();
    expect(screen.getByText(/Ravi is confirmed\. .* from 11:10 am IST/)).toBeTruthy();
    expect(bodyOf(sent, "POST", "/api/payees/p-new/verify")).toEqual({ challenge_id: "ch-1", otp: "135790" });
    expect(cacheText(client)).not.toContain("135790");
    expect(cacheText(client)).not.toContain("tok-1");
  });

  it("says plainly when the hourly lookup limit is reached", async () => {
    routeFetch({
      "GET /api/payees": json(200, []),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/payees/lookup": json(
        429,
        { error: { code: "rate_limited", message: "Too many attempts. Please wait and try again." }, request_id: "r" },
        { "Retry-After": "2580" },
      ),
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Add payee" }));
    type("Handle or account number", "ravi0427@securebank");
    click("Look up");
    const alert = await screen.findByText(/most payees allowed/);
    expect(alert.textContent).toBe("You've looked up the most payees allowed this hour (10). Try again in 43 min.");
    expect(screen.getByRole("button", { name: "Look up" }).hasAttribute("disabled")).toBe(true);
  });

  it("shows the API's message when no account matches, and field errors on the field", async () => {
    routeFetch({
      "GET /api/payees": json(200, []),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/payees/lookup": [
        apiError(404, "not_found", "No account matches. Check the handle or account number."),
        apiError(422, "validation_failed", "Some fields are invalid.", {
          fields: { handle_or_account: "That account number isn't valid. Check for a mistyped digit." },
        }),
      ],
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Add payee" }));
    type("Handle or account number", "nobody0000@securebank");
    click("Look up");
    expect(await screen.findByText("No account matches. Check the handle or account number.")).toBeTruthy();
    type("Handle or account number", "100000000013");
    click("Look up");
    expect(await screen.findByText("That account number isn't valid. Check for a mistyped digit.")).toBeTruthy();
  });

  it("goes back to the lookup when the lookup has expired", async () => {
    routeFetch({
      "GET /api/payees": json(200, []),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/payees/lookup": found(),
      "POST /api/payees": apiError(404, "not_found", "That lookup has expired. Look the payee up again."),
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Add payee" }));
    type("Handle or account number", "ravi0427@securebank");
    click("Look up");
    type(await screen.findByText("R**** Sharma").then(() => "Nickname"), "Ravi");
    click("Add and email me a code");
    expect(await screen.findByLabelText("Handle or account number")).toBeTruthy();
  });

  it("explains a payee saved without a code (one code a minute)", async () => {
    routeFetch({
      "GET /api/payees": json(200, []),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/payees/lookup": found(),
      "POST /api/payees": json(
        429,
        { error: { code: "rate_limited", message: "Too many attempts. Please wait and try again." }, request_id: "r" },
        { "Retry-After": "42" },
      ),
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Add payee" }));
    type("Handle or account number", "ravi0427@securebank");
    click("Look up");
    await screen.findByText("R**** Sharma");
    type("Nickname", "Ravi");
    click("Add and email me a code");
    expect(await screen.findByText("Payee saved, not confirmed yet")).toBeTruthy();
    expect(screen.getByText(/In 42 seconds, choose Confirm/)).toBeTruthy();
  });

  it("confirms a waiting payee later: sends a code, then checks it", async () => {
    const sent = routeFetch({
      "GET /api/payees": json(200, [payee({ id: "p-2", nickname: "Flat 4B", status: "pending_otp", active_at: null })]),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/payees/p-2/resend": [
        json(429, { error: { code: "rate_limited", message: "Too many attempts. Please wait and try again." }, request_id: "r" }, { "Retry-After": "2" }),
        json(200, { challenge_id: "ch-9" }),
      ],
      "POST /api/payees/p-2/verify": [
        apiError(423, "locked", "Too many wrong codes. Ask for a new code."),
      ],
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Confirm" }));
    expect(await screen.findByText("Confirm Flat 4B")).toBeTruthy();
    expect(screen.queryByLabelText("Code from the email")).toBeNull(); // no code yet

    click("Send a code");
    expect(await screen.findByText("Too many attempts. Please wait and try again.")).toBeTruthy();
    // The button waits out the server's Retry-After, then works again.
    expect(screen.getByRole("button", { name: /Send a code \(0:0[1-3]\)/ }).hasAttribute("disabled")).toBe(true);
    await waitFor(() => expect(screen.getByRole("button", { name: "Send a code" }).hasAttribute("disabled")).toBe(false), {
      timeout: 4000,
    });
    click("Send a code");
    await screen.findByLabelText("Code from the email");
    type("Code from the email", "111111");
    click("Confirm payee");
    expect(await screen.findByText("Too many wrong codes. Ask for a new code.")).toBeTruthy();
    expect(bodyOf(sent, "POST", "/api/payees/p-2/verify")).toEqual({ challenge_id: "ch-9", otp: "111111" });
    expect((screen.getByLabelText("Code from the email") as HTMLInputElement).value).toBe("");
  });
});

describe("payee choice on the transfer screen", () => {
  it("lists every payee but only an active one can be chosen", async () => {
    routeFetch({
      "GET /api/payees": json(200, [
        payee({ nickname: "Mom" }),
        payee({ id: "p-2", nickname: "Ravi", status: "cooling", active_at: "2026-11-30T05:40:00Z" }),
        payee({ id: "p-3", nickname: "Flat 4B", status: "pending_otp", active_at: null }),
      ]),
    });
    const onChange = vi.fn();
    await renderPage(async () => {
      const { PayeeSelect } = await import("@/components/bank/PayeeSelect");
      return { default: () => <PayeeSelect id="payee" value="" onChange={onChange} /> };
    });
    const mom = (await screen.findByRole("option", { name: /^Mom/ })) as HTMLOptionElement;
    const ravi = screen.getByRole("option", { name: /^Ravi/ }) as HTMLOptionElement;
    const flat = screen.getByRole("option", { name: /^Flat 4B/ }) as HTMLOptionElement;
    expect(mom.disabled).toBe(false);
    expect(ravi.disabled).toBe(true);
    expect(ravi.textContent).toContain("available at 11:10 am IST");
    expect(flat.disabled).toBe(true);
    expect(flat.textContent).toContain("not confirmed");
  });
});
