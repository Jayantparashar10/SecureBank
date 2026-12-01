import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, json, me, renderPage, routeFetch } from "./helpers";

// Dashboard and account pages against a fake API.

const spies = vi.hoisted(() => ({ accountId: "acc-1" }));
vi.mock("next/navigation", () => ({ useParams: () => ({ accountId: spies.accountId }), usePathname: () => "/dashboard" }));
vi.mock("@/lib/session/session", () => ({ useSession: () => ({ data: me() }) }));

beforeEach(() => {
  spies.accountId = "acc-1";
});

const savings = {
  id: "acc-1",
  type: "savings",
  masked_number: "XXXXXXXX9012",
  handle: "asha1234@securebank",
  balance: "1234567.5",
  status: "active",
};
const tx = (over: object = {}) => ({
  id: crypto.randomUUID(),
  reference: "TXNABCDEFGHIJ",
  direction: "debit",
  amount: "250.00",
  counterparty_masked: "K**** Rao",
  remark: "",
  status: "completed",
  created_at: "2026-11-29T04:00:00Z",
  balance_after: "9750.00",
  ...over,
});
const page = (items: object[], next_cursor: string | null = null) => json(200, { items, next_cursor });
const limits = () => json(200, {
  per_transfer: "25000.00",
  daily: "50000.00",
  used_today: "12345.50",
  daily_remaining: "37654.50",
  daily_used_percent: 24,
  transfers_this_hour: 2,
  hourly_max: 5,
});

describe("dashboard", () => {
  const load = () => import("@/app/(bank)/dashboard/page");

  it("shows each balance exactly as the API sent it, with the number masked", async () => {
    const sent = routeFetch({
      "GET /api/accounts": json(200, [savings, { ...savings, id: "acc-2", balance: "0.05", status: "frozen", masked_number: "XXXXXXXX3456" }]),
      "GET /api/accounts/acc-1/transactions": page([]),
      "GET /api/limits": limits(),
    });
    await renderPage(load);
    const cards = await screen.findAllByRole("link", { name: /savings account/i });
    expect(cards).toHaveLength(2);
    expect(within(cards[0]).getByTestId("balance").textContent).toBe("₹12,34,567.50");
    expect(within(cards[1]).getByTestId("balance").textContent).toBe("₹0.05");
    expect(cards[0].getAttribute("href")).toBe("/accounts/acc-1");
    expect(cards[0].textContent).toContain("XXXXXXXX9012");
    expect(within(cards[1]).getByText("frozen")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Hello, Asha" })).toBeTruthy();
    await waitFor(() => expect(sent).toHaveLength(3));
  });

  it("shows the last 5 transactions of the savings account, remarks as text", async () => {
    const sent = routeFetch({
      "GET /api/accounts": json(200, [savings]),
      "GET /api/accounts/acc-1/transactions": page([
        tx({ direction: "credit", amount: "10000.00", counterparty_masked: "SecureBank", remark: "<b>hi</b>" }),
        tx({ status: "held", balance_after: null, amount: "6000.00" }),
      ]),
      "GET /api/limits": limits(),
    });
    await renderPage(load);
    expect(await screen.findByText("From SecureBank")).toBeTruthy();
    expect(screen.getByText("<b>hi</b>")).toBeTruthy();
    // Screen readers hear "Received"; the "+" is visual only.
    expect(screen.getByText((_, el) => el?.tagName === "P" && el.textContent === "Received + ₹10,000.00")).toBeTruthy();
    expect(screen.getByText("Under review")).toBeTruthy();
    const call = sent.find((s) => s.path === "/api/accounts/acc-1/transactions")!;
    expect(new URLSearchParams(call.query).get("limit")).toBe("5");
  });

  it("shows the limits from the API, percentage included", async () => {
    routeFetch({ "GET /api/accounts": json(200, [savings]), "GET /api/accounts/acc-1/transactions": page([]), "GET /api/limits": limits() });
    await renderPage(load);
    expect(await screen.findByText("₹12,345.50 of ₹50,000.00 used today")).toBeTruthy();
    const bar = screen.getByRole("progressbar", { name: "Daily limit used" }) as HTMLProgressElement;
    expect(bar.value).toBe(24);
    expect(screen.getByText(/₹37,654\.50 left today/)).toBeTruthy();
    expect(screen.getByText("2 of 5 transfers in the last hour")).toBeTruthy();
    expect(screen.getByText("Up to ₹25,000.00 per transfer")).toBeTruthy();
  });

  it("shows a failure with its request ID", async () => {
    // (A 4xx: queries retry 5xx answers with back-off.)
    routeFetch({ "GET /api/accounts": apiError(403, "forbidden", "You don't have access to this."), "GET /api/limits": limits() });
    await renderPage(load);
    expect((await screen.findByRole("alert")).textContent).toContain("Request ID: req-1");
  });
});

describe("account page", () => {
  const load = () => import("@/app/(bank)/accounts/[accountId]/page");
  const detail = () => json(200, { ...savings, account_number: "100000000012", created_at: "2026-11-01T06:30:00Z" });
  const txPath = "GET /api/accounts/acc-1/transactions";

  it("shows the full account number and the balance to the paisa", async () => {
    routeFetch({ "GET /api/accounts/acc-1": detail(), [txPath]: page([tx()]) });
    await renderPage(load);
    expect(await screen.findByText("1000 0000 0012")).toBeTruthy();
    expect(screen.getByTestId("balance").textContent).toBe("₹12,34,567.50");
  });

  it("shows another customer's account (the API's 404) as not found", async () => {
    spies.accountId = "someone-elses";
    const sent = routeFetch({ "GET /api/accounts/someone-elses": apiError(404, "not_found", "Not found.") });
    await renderPage(load);
    expect(await screen.findByRole("heading", { name: "Account not found" })).toBeTruthy();
    expect(sent.map((s) => s.path)).toEqual(["/api/accounts/someone-elses"]); // no transactions asked for
  });

  it("loads more with the cursor until there are no more", async () => {
    const sent = routeFetch({ "GET /api/accounts/acc-1": detail(), [txPath]: [page([tx({ remark: "first page" })], "cur-1"), page([tx({ remark: "second page" })])] });
    await renderPage(load);
    await screen.findByText("first page");
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("second page")).toBeTruthy();
    expect(screen.getByText("first page")).toBeTruthy();
    expect(new URLSearchParams(sent[2].query).get("cursor")).toBe("cur-1");
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
  });

  it("filters by India dates, and the CSV link follows the filter", async () => {
    const sent = routeFetch({ "GET /api/accounts/acc-1": detail(), [txPath]: [page([]), page([tx({ remark: "in range" })])] });
    await renderPage(load);
    const csv = await screen.findByRole("link", { name: "Download CSV statement" });
    expect(csv.getAttribute("href")).toBe("/api/accounts/acc-1/statement.csv");

    fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-10-01" } });
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-10-31" } });
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findByText("in range")).toBeTruthy();
    const q = new URLSearchParams(sent[2].query);
    expect([q.get("from"), q.get("to")]).toEqual(["2026-10-01", "2026-10-31"]);
    expect(csv.getAttribute("href")).toBe("/api/accounts/acc-1/statement.csv?from=2026-10-01&to=2026-10-31");
  });

  it("shows the API's range errors on the date fields", async () => {
    routeFetch({
      "GET /api/accounts/acc-1": detail(),
      [txPath]: [page([]), apiError(422, "validation_failed", "Some fields are invalid.", { fields: { from: "Choose at most one year." } })],
    });
    await renderPage(load);
    await screen.findByText("No transactions in this period.");
    fireEvent.change(screen.getByLabelText("From"), { target: { value: "2024-01-01" } });
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findByText("Choose at most one year.")).toBeTruthy();
  });
});
