import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, cacheText, csrf, json, renderPage, routeFetch, type Sent } from "./helpers";

// The transfer step machine against a fake API.

const spies = vi.hoisted(() => ({ transferId: "t-1" }));
vi.mock("next/navigation", () => ({ useParams: () => ({ transferId: spies.transferId }), usePathname: () => "/transfer" }));

beforeEach(() => {
  spies.transferId = "t-1";
});

const inMin = (m: number) => new Date(Date.now() + m * 60_000).toISOString();
const account = { id: "acc-1", type: "savings", masked_number: "XXXXXXXX9012", handle: "asha1234@securebank", balance: "10000.00", status: "active" };
const payee = { id: "p-1", nickname: "Kiran rent", display_name_masked: "K**** Rao", masked_number: "XXXXXXXX3456", status: "active", active_at: inMin(-60) };
const limits = () =>
  json(200, { per_transfer: "25000.00", daily: "50000.00", used_today: "0.00", daily_remaining: "50000.00", daily_used_percent: 0, transfers_this_hour: 0, hourly_max: 5 });
const draft = (over: object = {}) => ({
  transfer_id: "t-1",
  reference: "TXNABCDEFGHIJ",
  status: "awaiting_pin",
  summary: { amount: "1500.00", from_masked: "XXXXXXXX9012", payee_masked: "K**** Rao" },
  expires_at: inMin(10),
  ...over,
});
const detail = (status: string, over: object = {}) =>
  json(200, {
    ...draft({ status }),
    remark: "",
    hold_reason: null,
    created_at: inMin(-1),
    completed_at: null,
    expires_at: null,
    history: [{ status: "awaiting_pin", at: inMin(-1) }],
    ...over,
  });
const challenge = (id = "ch-1") => json(200, { status: "awaiting_otp", challenge_id: id, otp_expires_at: inMin(5) });

const base = (extra: Record<string, Response | Response[]> = {}) =>
  routeFetch({
    "GET /api/accounts": json(200, [account]),
    "GET /api/payees": json(200, [payee]),
    "GET /api/limits": limits(),
    "GET /api/auth/csrf": csrf("t"),
    ...extra,
  });

const load = () => import("@/app/(bank)/transfer/page");
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
const posts = (sent: Sent[], path: string) => sent.filter((s) => s.method === "POST" && s.path === path);

async function fillDetails(amount = "1500", remark = "Rent") {
  await screen.findByRole("option", { name: /^Kiran rent/ });
  await waitFor(() => expect((screen.getByLabelText("From") as HTMLSelectElement).value).toBe("acc-1"));
  type("To", "p-1");
  type("Amount (₹)", amount);
  type("Remark (optional)", remark);
}

describe("transfer details", () => {
  it("checks the amount and remark before asking the API", async () => {
    const sent = base();
    await renderPage(load);
    await fillDetails("12.345");
    click("Continue");
    expect(await screen.findByText("Enter an amount like 1500 or 1500.50.")).toBeTruthy();
    type("Amount (₹)", "0.00");
    click("Continue");
    expect(await screen.findByText("Enter an amount above zero.")).toBeTruthy();
    type("Amount (₹)", "25000.01");
    click("Continue");
    expect(await screen.findByText("The most you can send at once is ₹25,000.00.")).toBeTruthy();
    type("Amount (₹)", "25000");
    type("Remark (optional)", "tab\there");
    click("Continue");
    expect(await screen.findByText("Remove special control characters.")).toBeTruthy();
    expect(posts(sent, "/api/transfers")).toHaveLength(0);
  });

  it("shows the API's field errors on the fields", async () => {
    base({
      "POST /api/transfers": apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { amount: "That's more than you have left today." },
      }),
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    expect(await screen.findByText("That's more than you have left today.")).toBeTruthy();
  });

  it("reuses the Idempotency-Key for a retry of the same details, and makes a new one for changed details", async () => {
    const sent = base({
      "POST /api/transfers": [apiError(503, "internal", "Something went wrong. Please try again."), apiError(503, "internal", "x"), json(201, draft())],
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    await screen.findByText("Something went wrong. Please try again.");
    click("Continue"); // retry: same details
    await waitFor(() => expect(posts(sent, "/api/transfers")).toHaveLength(2));
    type("Amount (₹)", "1600");
    click("Continue");
    await screen.findByText("Check the transfer");
    const [first, retry, changed] = posts(sent, "/api/transfers").map((s) => s.idempotencyKey);
    expect(first).toMatch(/^[0-9a-f-]{36}$/);
    expect(retry).toBe(first);
    expect(changed).not.toBe(first);
    expect(JSON.parse(posts(sent, "/api/transfers")[2].body)).toEqual({ from_account_id: "acc-1", payee_id: "p-1", amount: "1600", remark: "Rent" });
  });

  it("a double click sends one draft key", async () => {
    const sent = base({ "POST /api/transfers": json(201, draft()) });
    await renderPage(load);
    await fillDetails();
    const button = screen.getByRole("button", { name: "Continue" });
    fireEvent.click(button);
    fireEvent.click(button);
    await screen.findByText("Check the transfer");
    const keys = new Set(posts(sent, "/api/transfers").map((s) => s.idempotencyKey));
    expect(keys.size).toBe(1);
  });
});

describe("transfer steps", () => {
  it("review shows the server's summary; PIN, code, then the receipt; secrets never kept", async () => {
    const sent = base({
      "POST /api/transfers": json(201, draft()),
      "POST /api/transfers/t-1/pin": challenge(),
      "POST /api/transfers/t-1/confirm": json(200, { status: "completed", reference: "TXNABCDEFGHIJ", new_balance: "8500.00" }),
    });
    const client = await renderPage(load);
    await fillDetails("1500"); // typed "1500"; the server's summary says "1500.00"
    click("Continue");
    await screen.findByText("Check the transfer");
    expect(screen.getByTestId("amount").textContent).toBe("₹1,500.00");
    expect(screen.getByText("K**** Rao")).toBeTruthy();
    expect(screen.getByText("TXNABCDEFGHIJ")).toBeTruthy();

    click("Continue to PIN");
    type("Transaction PIN", "135790");
    click("Continue");
    await screen.findByText("Enter the emailed code");
    expect(JSON.parse(posts(sent, "/api/transfers/t-1/pin")[0].body)).toEqual({ pin: "135790" });
    expect(screen.getByText(/^The code expires in [45]:[0-5]\d\.$/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Send a new code \(\d:\d\d\)/ }).hasAttribute("disabled")).toBe(true);

    type("Code from the email", "246810");
    click("Confirm transfer");
    expect(await screen.findByRole("heading", { name: "Money sent" })).toBeTruthy();
    expect(screen.getByTestId("new-balance").textContent).toBe("₹8,500.00");
    expect(screen.getByTestId("reference").textContent).toBe("TXNABCDEFGHIJ");
    expect(JSON.parse(posts(sent, "/api/transfers/t-1/confirm")[0].body)).toEqual({ challenge_id: "ch-1", otp: "246810" });
    expect(screen.getByRole("link", { name: "View transfer details" }).getAttribute("href")).toBe("/transfer/t-1");

    // Balances and limits are stale after the decision (read again where shown next).
    expect(client.getQueryState(["accounts"])?.isInvalidated).toBe(true);
    expect(client.getQueryState(["limits"])?.isInvalidated).toBe(true);
    const cache = cacheText(client);
    expect(cache).not.toContain("135790");
    expect(cache).not.toContain("246810");
  });

  it("a wrong PIN names the attempts left and clears the field", async () => {
    base({
      "POST /api/transfers": json(201, draft()),
      "POST /api/transfers/t-1/pin": apiError(422, "validation_failed", "Some fields are invalid.", { fields: { pin: "Incorrect PIN. 2 attempts left." } }),
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    click(await screen.findByRole("button", { name: "Continue to PIN" }).then(() => "Continue to PIN"));
    type("Transaction PIN", "000000");
    click("Continue");
    expect(await screen.findByText("Incorrect PIN. 2 attempts left.")).toBeTruthy();
    expect((screen.getByLabelText("Transaction PIN") as HTMLInputElement).value).toBe("");
  });

  it("a PIN lock (423) ends the flow with what to do next", async () => {
    const sent = base({
      "POST /api/transfers": json(201, draft()),
      "POST /api/transfers/t-1/pin": apiError(423, "locked", "Your Transaction PIN is locked after 3 wrong tries, so this transfer was cancelled. Reset your PIN in Settings."),
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    fireEvent.click(await screen.findByRole("button", { name: "Continue to PIN" }));
    type("Transaction PIN", "000000");
    click("Continue");
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("heading", { name: "Your PIN is locked" })).toBeTruthy();
    expect(alert.textContent).toContain("reset your Transaction PIN in Settings");
    expect(within(alert).getByRole("link", { name: "reset your Transaction PIN in Settings" }).getAttribute("href")).toBe("/settings/security#pin");
    expect(alert.textContent).toContain("No money moved.");
    expect(screen.queryByLabelText("Transaction PIN")).toBeNull();
    expect(posts(sent, "/api/transfers/t-1/confirm")).toHaveLength(0);
  });

  it("a wrong code stays on the step; a new code replaces the challenge", async () => {
    const sent = base({
      "POST /api/transfers": json(201, draft()),
      "POST /api/transfers/t-1/pin": json(200, { status: "awaiting_otp", challenge_id: "ch-1", otp_expires_at: inMin(5) }),
      "POST /api/transfers/t-1/confirm": [
        apiError(422, "validation_failed", "Some fields are invalid.", { fields: { otp: "That code is incorrect or has expired." } }),
        json(200, { status: "held", reference: "TXNABCDEFGHIJ", new_balance: "10000.00" }),
      ],
      "POST /api/transfers/t-1/otp/resend": json(200, { challenge_id: "ch-2", otp_expires_at: inMin(5) }),
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    fireEvent.click(await screen.findByRole("button", { name: "Continue to PIN" }));
    type("Transaction PIN", "135790");
    click("Continue");
    await screen.findByText("Enter the emailed code");
    type("Code from the email", "111111");
    click("Confirm transfer");
    expect(await screen.findByText("That code is incorrect or has expired.")).toBeTruthy();
    expect((screen.getByLabelText("Code from the email") as HTMLInputElement).value).toBe("");

    // The resend waits for the 60 s spacing; skip it by moving the clock.
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 61_000 });
    await waitFor(() => expect(screen.getByRole("button", { name: "Send a new code" }).hasAttribute("disabled")).toBe(false), { timeout: 3000 });
    vi.useRealTimers();
    click("Send a new code");
    await waitFor(() => expect(posts(sent, "/api/transfers/t-1/otp/resend")).toHaveLength(1));
    type("Code from the email", "222222");
    click("Confirm transfer");
    expect(await screen.findByRole("heading", { name: "Transfer under review" })).toBeTruthy();
    expect(JSON.parse(posts(sent, "/api/transfers/t-1/confirm")[1].body)).toEqual({ challenge_id: "ch-2", otp: "222222" });
    expect(screen.getByText("Balance (unchanged)")).toBeTruthy();
  });

  it("a confirm that fails a re-check shows the transfer's real state", async () => {
    base({
      "POST /api/transfers": json(201, draft()),
      "POST /api/transfers/t-1/pin": challenge(),
      "POST /api/transfers/t-1/confirm": apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { amount: "Your balance doesn't cover this amount." },
      }),
      "GET /api/transfers/t-1": detail("failed"),
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    fireEvent.click(await screen.findByRole("button", { name: "Continue to PIN" }));
    type("Transaction PIN", "135790");
    click("Continue");
    await screen.findByText("Enter the emailed code");
    type("Code from the email", "246810");
    click("Confirm transfer");
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("heading", { name: "Transfer failed" })).toBeTruthy();
    expect(alert.textContent).toContain("No money moved.");
  });

  it("cancel at review ends the draft; starting again keeps the details with a new key", async () => {
    const sent = base({
      "POST /api/transfers": [json(201, draft()), json(201, draft({ transfer_id: "t-2" }))],
      "POST /api/transfers/t-1/cancel": json(200, { status: "cancelled" }),
    });
    await renderPage(load);
    await fillDetails("700");
    click("Continue");
    fireEvent.click(await screen.findByRole("button", { name: "Cancel transfer" }));
    expect(await screen.findByRole("heading", { name: "Transfer cancelled" })).toBeTruthy();
    expect(posts(sent, "/api/transfers/t-1/cancel")).toHaveLength(1);
    click("Send another transfer");
    expect(((await screen.findByLabelText("Amount (₹)")) as HTMLInputElement).value).toBe("700");
    await screen.findByRole("option", { name: /^Kiran rent/ });
    click("Continue");
    await screen.findByText("Check the transfer");
    const [a, b] = posts(sent, "/api/transfers").map((s) => s.idempotencyKey);
    expect(b).not.toBe(a);
  });

  it("an expired draft (409) ends the flow with its state", async () => {
    base({
      "POST /api/transfers": json(201, draft()),
      "POST /api/transfers/t-1/pin": apiError(409, "conflict", "This transfer expired. Start a new one."),
      "GET /api/transfers/t-1": detail("expired"),
    });
    await renderPage(load);
    await fillDetails();
    click("Continue");
    fireEvent.click(await screen.findByRole("button", { name: "Continue to PIN" }));
    type("Transaction PIN", "135790");
    click("Continue");
    expect(await screen.findByRole("heading", { name: "Transfer expired" })).toBeTruthy();
    expect(screen.getByText("This transfer expired. Start a new one.")).toBeTruthy();
  });
});

describe("transfer details page", () => {
  const loadDetail = () => import("@/app/(bank)/transfer/[transferId]/page");

  it("explains a held transfer", async () => {
    routeFetch({ "GET /api/transfers/t-1": detail("held", { hold_reason: "most_of_balance", remark: "<b>rent</b>" }) });
    await renderPage(loadDetail);
    expect((await screen.findByRole("note")).textContent).toContain("more than 80% of your balance");
    expect(screen.getByText("<b>rent</b>")).toBeTruthy();
    expect(screen.getByTestId("amount").textContent).toBe("₹1,500.00");
  });

  it("says when an unfinished draft expires", async () => {
    routeFetch({ "GET /api/transfers/t-1": detail("awaiting_otp", { expires_at: "2026-11-30T05:40:00Z" }) });
    await renderPage(loadDetail);
    expect(await screen.findByText(/Not finished: it expires at .*11:10 am IST/)).toBeTruthy();
  });

  it("shows another customer's transfer as not found", async () => {
    spies.transferId = "t-9";
    routeFetch({ "GET /api/transfers/t-9": apiError(404, "not_found", "Not found.") });
    await renderPage(loadDetail);
    expect(await screen.findByRole("heading", { name: "Transfer not found" })).toBeTruthy();
  });
});
