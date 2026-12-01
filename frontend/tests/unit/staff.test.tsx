import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, csrf, json, me, renderPage, routeFetch, type Sent } from "./helpers";

// The staff console against a fake API.

const spies = vi.hoisted(() => ({ role: "support" as "support" | "manager" | "auditor", customerId: "SB00000001", kycId: "k-1" }));
vi.mock("next/navigation", () => ({ usePathname: () => "/staff", useParams: () => ({ kycId: spies.kycId }) }));
vi.mock("@/lib/session/session", () => ({
  useSession: () => {
    const m = me({ role: spies.role });
    return { data: { ...m, user: { ...m.user, customer_id: spies.customerId } } };
  },
}));

beforeEach(() => {
  spies.role = "support";
  spies.customerId = "SB00000001";
  spies.kycId = "k-1";
});

const t = "2026-11-30T05:40:00Z";
const posted = (sent: Sent[], path: string) => sent.filter((s) => s.method === "POST" && s.path === path).map((s) => JSON.parse(s.body || "{}"));
const type = (label: string, value: string, scope: HTMLElement = document.body) =>
  fireEvent.change(within(scope).getByLabelText(label), { target: { value } });
const click = (name: string | RegExp, scope: HTMLElement = document.body) => fireEvent.click(within(scope).getByRole("button", { name }));

describe("overview", () => {
  const load = () => import("@/app/staff/page");

  it("support sees KYC and request counts, not held transfers", async () => {
    routeFetch({ "GET /api/staff/summary": json(200, { pending_kyc: 4, pending_requests: 2, held_transfers: null }) });
    await renderPage(load);
    const counts = await screen.findAllByTestId("count");
    expect(counts.map((c) => c.textContent)).toEqual(["4", "2"]);
    expect(screen.queryByText("Transfers held for review")).toBeNull();
  });

  it("a manager also sees held transfers", async () => {
    spies.role = "manager";
    routeFetch({ "GET /api/staff/summary": json(200, { pending_kyc: 0, pending_requests: 1, held_transfers: 3 }) });
    await renderPage(load);
    expect((await screen.findByText("Transfers held for review")).closest("a")!.getAttribute("href")).toBe("/staff/held-transfers");
  });
});

describe("KYC", () => {
  const detail = (over: object = {}) =>
    json(200, {
      customer: { customer_id: "SB12345678", full_name: "Asha Rao", email_masked: "a***@example.com", mobile_masked: "XXXXXX3210", joined_at: t },
      doc_type: "passport",
      mime: "application/pdf",
      size_bytes: 20480,
      sha256: "a".repeat(64),
      status: "pending",
      uploaded_at: t,
      ...over,
    });

  it("lists the queue by status", async () => {
    const sent = routeFetch({
      "GET /api/staff/kyc": [
        json(200, { items: [{ kyc_id: "k-1", customer_id: "SB12345678", full_name: "Asha Rao", doc_type: "passport", uploaded_at: t, status: "pending" }], next_cursor: null }),
        json(200, { items: [], next_cursor: null }),
      ],
    });
    await renderPage(() => import("@/app/staff/kyc/page"));
    expect((await screen.findByText("Asha Rao")).closest("a")!.getAttribute("href")).toBe("/staff/kyc/k-1");
    fireEvent.click(screen.getByLabelText("Rejected"));
    expect(await screen.findByText("Nothing here.")).toBeTruthy();
    const qs = sent.map((s) => new URLSearchParams(s.query).get("status"));
    expect(qs).toEqual(["pending", "rejected"]);
  });

  it("offers the document as a download only, then approves without a reason", async () => {
    const sent = routeFetch({
      "GET /api/staff/kyc/k-1": [detail(), detail({ status: "approved" })],
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/staff/kyc/k-1/decision": json(200, { status: "approved", account_masked: "XXXXXXXX9012" }),
    });
    await renderPage(() => import("@/app/staff/kyc/[kycId]/page"));
    const link = await screen.findByRole("link", { name: "Download the document" });
    expect(link.getAttribute("href")).toBe("/api/staff/kyc/k-1/document");
    expect(link.hasAttribute("download")).toBe(true);
    expect(document.querySelector("img, iframe, object, embed")).toBeNull();

    click("Approve");
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText("Reason")).toBeNull();
    click("Approve", dialog);
    expect(await screen.findByText(/Approved\. The customer's account XXXXXXXX9012 is open/)).toBeTruthy();
    expect(posted(sent, "/api/staff/kyc/k-1/decision")).toEqual([{ decision: "approve" }]);
  });

  it("rejects only with a reason", async () => {
    const sent = routeFetch({
      "GET /api/staff/kyc/k-1": detail(),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/staff/kyc/k-1/decision": json(200, { status: "rejected" }),
    });
    await renderPage(() => import("@/app/staff/kyc/[kycId]/page"));
    click(await screen.findByRole("button", { name: "Reject" }).then(() => "Reject"));
    const dialog = await screen.findByRole("dialog");
    click("Reject", dialog);
    expect(await within(dialog).findByText("Give a reason.")).toBeTruthy();
    type("Reason", "  The photo is blurred.  ", dialog);
    click("Reject", dialog);
    expect(await screen.findByText("Rejected. The customer can upload another document.")).toBeTruthy();
    expect(posted(sent, "/api/staff/kyc/k-1/decision")).toEqual([{ decision: "reject", reason: "The photo is blurred." }]);
  });
});

describe("customer lookup", () => {
  it("looks up an exact ID only, and says when there's none", async () => {
    const sent = routeFetch({
      "GET /api/staff/customers": [
        apiError(404, "not_found", "Not found."),
        json(200, {
          customer: { customer_id: "SB12345678", full_name: "Asha Rao", email_masked: "a***@example.com", mobile_masked: "XXXXXX3210", joined_at: t },
          accounts: [{ id: "acc-1", type: "savings", masked_number: "XXXXXXXX9012", handle: "asha1234@securebank", balance: "10000.00", status: "active" }],
          status: "active",
          kyc_status: "approved",
        }),
      ],
    });
    await renderPage(() => import("@/app/staff/customers/page"));
    type("Customer ID", "asha");
    click("Look up");
    expect(await screen.findByText("A customer ID is SB followed by 8 digits.")).toBeTruthy();
    expect(sent).toHaveLength(0);
    type("Customer ID", " sb00000000 ");
    click("Look up");
    expect(await screen.findByText("No customer has that ID.")).toBeTruthy();
    expect(new URLSearchParams(sent[0].query).get("customer_id")).toBe("SB00000000");
    type("Customer ID", "SB12345678");
    click("Look up");
    expect(await screen.findByText("XXXXXXXX9012")).toBeTruthy();
    expect(screen.getByText("₹10,000.00")).toBeTruthy();
  });
});

describe("requests", () => {
  const load = () => import("@/app/staff/requests/page");
  const req = (over: object = {}) => ({
    request_id: "r-1",
    type: "cash_deposit",
    target_customer_id: "SB12345678",
    account_masked: "XXXXXXXX9012",
    amount: "5000.00",
    reason: "Cash at branch",
    status: "pending",
    maker_customer_id: "SB00000002",
    created_at: t,
    expires_at: t,
    ...over,
  });
  const list = (items: object[]) => json(200, { items, next_cursor: null });

  it("a support user never sees Approve or Reject", async () => {
    routeFetch({ "GET /api/staff/requests": list([req(), req({ request_id: "r-2", maker_customer_id: "SB00000001" })]) });
    await renderPage(load);
    const items = within(await screen.findByRole("list", { name: "Requests" })).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reject" })).toBeNull();
  });

  it("a manager decides others' requests, never their own", async () => {
    spies.role = "manager";
    spies.customerId = "SB00000009";
    const sent = routeFetch({
      "GET /api/staff/requests": list([req(), req({ request_id: "r-2", maker_customer_id: "SB00000009", type: "freeze_account", amount: null })]),
      "GET /api/staff/summary": json(200, { pending_kyc: 0, pending_requests: 0, held_transfers: 0 }),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/staff/requests/r-1/approve": json(200, { status: "approved" }),
    });
    await renderPage(load);
    const [others, own] = within(await screen.findByRole("list", { name: "Requests" })).getAllByRole("listitem");
    expect(own.textContent).toContain("(you)");
    expect(within(own).queryByRole("button", { name: "Approve" })).toBeNull();
    fireEvent.click(within(others).getByRole("button", { name: "Approve" }));
    const dialog = await screen.findByRole("dialog");
    type("Authenticator code", "123456", dialog);
    click("Approve", dialog);
    await waitFor(() => expect(posted(sent, "/api/staff/requests/r-1/approve")).toEqual([{ totp_code: "123456" }]));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("raises a cash deposit for one of the customer's accounts", async () => {
    const sent = routeFetch({
      "GET /api/staff/requests": list([]),
      "GET /api/staff/customers": json(200, {
        customer: { customer_id: "SB12345678", full_name: "Asha Rao", email_masked: "a***@example.com", mobile_masked: "XXXXXX3210", joined_at: t },
        accounts: [{ id: "acc-1", type: "savings", masked_number: "XXXXXXXX9012", handle: "asha1234@securebank", balance: "10000.00", status: "active" }],
        status: "active",
        kyc_status: "approved",
      }),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/staff/requests": json(201, { request_id: "r-9", status: "pending" }),
    });
    await renderPage(load);
    await screen.findByText("Nothing here.");
    const form = screen.getByRole("region", { name: "Raise a request" });
    type("Type", "cash_deposit", form);
    type("Customer ID", "sb12345678", form);
    click("Find accounts", form);
    await within(form).findByRole("option", { name: /XXXXXXXX9012/ });
    type("Account", "acc-1", form);
    type("Amount (₹)", "100000.01", form);
    type("Reason", "Cash at branch", form);
    click("Raise request", form);
    expect(await within(form).findByText("At most ₹1,00,000.00.")).toBeTruthy();
    type("Amount (₹)", "2500.50", form);
    click("Raise request", form);
    expect(await within(form).findByText("Request raised. It waits for a manager.")).toBeTruthy();
    expect(posted(sent, "/api/staff/requests")).toEqual([
      { type: "cash_deposit", target_customer_id: "SB12345678", reason: "Cash at branch", account_id: "acc-1", amount: "2500.50" },
    ]);
  });

  it("an authenticator reset needs no account or lookup", async () => {
    const sent = routeFetch({
      "GET /api/staff/requests": list([]),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/staff/requests": json(201, { request_id: "r-9", status: "pending" }),
    });
    await renderPage(load);
    await screen.findByText("Nothing here.");
    const form = screen.getByRole("region", { name: "Raise a request" });
    type("Type", "reset_authenticator", form);
    expect(within(form).queryByLabelText("Account")).toBeNull();
    type("Customer ID", "SB12345678", form);
    type("Reason", "Lost phone, ID checked", form);
    click("Raise request", form);
    await within(form).findByText("Request raised. It waits for a manager.");
    expect(posted(sent, "/api/staff/requests")).toEqual([{ type: "reset_authenticator", target_customer_id: "SB12345678", reason: "Lost phone, ID checked" }]);
    expect(sent.some((s) => s.path === "/api/staff/customers")).toBe(false);
  });
});

describe("held transfers", () => {
  it("releases with a code and says what happened", async () => {
    spies.role = "manager";
    const sent = routeFetch({
      "GET /api/staff/transfers/held": json(200, {
        items: [{ transfer_id: "t-1", reference: "TXNABCDEFGHIJ", customer_id: "SB12345678", amount: "6000.00", hold_reason: "new_device", created_at: t }],
        next_cursor: null,
      }),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/staff/transfers/t-1/release": json(200, { status: "failed" }),
    });
    await renderPage(() => import("@/app/staff/held-transfers/page"));
    expect(await screen.findByText(/Large transfer soon after a new-device sign-in/)).toBeTruthy();
    click("Release");
    const dialog = await screen.findByRole("dialog");
    type("Authenticator code", "123456", dialog);
    click("Release", dialog);
    expect(await screen.findByText(/TXNABCDEFGHIJ couldn't be sent/)).toBeTruthy();
    expect(posted(sent, "/api/staff/transfers/t-1/release")).toEqual([{ totp_code: "123456" }]);
  });
});

describe("security events", () => {
  it("filters by type and reason, shows details as text", async () => {
    const sent = routeFetch({
      "GET /api/staff/security-events": json(200, {
        items: [
          {
            seq: 7,
            occurred_at: t,
            actor: "SB12345678",
            actor_role: "customer",
            category: "security",
            action: "access_denied",
            target: { type: "route", id: "GET /api/accounts/{account_id}" },
            ip: "203.0.113.7",
            details: { reason: "not_found", status: "404", code: "<b>x</b>" },
          },
        ],
        next_cursor: null,
      }),
    });
    await renderPage(() => import("@/app/staff/security-events/page"));
    expect(await screen.findByText("access_denied")).toBeTruthy();
    expect(screen.getByText(/reason=not_found status=404 code=<b>x<\/b>/)).toBeTruthy();
    type("Type", "DROP TABLE");
    click("Show");
    expect(await screen.findByText("Lowercase letters and underscores, like login_failed.")).toBeTruthy();
    type("Type", "access_denied");
    type("Reason", "not_found");
    click("Show");
    await waitFor(() => expect(sent).toHaveLength(2));
    const q = new URLSearchParams(sent[1].query);
    expect([q.get("type"), q.get("reason"), q.get("from")]).toEqual(["access_denied", "not_found", null]);
  });
});
