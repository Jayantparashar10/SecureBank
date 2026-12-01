import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { apiError, csrf, json, renderPage, routeFetch } from "./helpers";

// The auditor's log and the chain check against a fake API.

vi.mock("next/navigation", () => ({ usePathname: () => "/audit" }));

const load = () => import("@/app/audit/page");
const entry = (seq: number, over: object = {}) => ({
  seq,
  occurred_at: "2026-11-30T05:40:00Z",
  actor: "SB12345678",
  actor_role: "customer",
  category: "money",
  action: "transfer_completed",
  target: { type: "transfer", id: "t-1" },
  ip: "203.0.113.7",
  details: { reference: "TXNABCDEFGHIJ", amount: "50.25" },
  ...over,
});

describe("audit log", () => {
  it("shows entries in a table, pages with the cursor and filters by action and date", async () => {
    const sent = routeFetch({
      "GET /api/audit/logs": [
        json(200, { items: [entry(12), entry(11, { actor: null, actor_role: null, target: null, ip: null, details: { note: "<script>x</script>" } })], next_cursor: "c-1" }),
        json(200, { items: [entry(10)], next_cursor: null }),
        json(200, { items: [], next_cursor: null }),
      ],
    });
    await renderPage(load);
    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(3); // header + 2
    expect(within(table).getByText("note=<script>x</script>")).toBeTruthy();
    expect(document.querySelector("tbody script")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(within(table).getAllByRole("row")).toHaveLength(4));
    expect(new URLSearchParams(sent[1].query).get("cursor")).toBe("c-1");
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "Transfer Completed" } });
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findByText("Lowercase letters and underscores, like login_failed.")).toBeTruthy();
    expect(sent).toHaveLength(2);

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: " login_failed " } });
    fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-11-01" } });
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-11-30" } });
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findByText("No entries match.")).toBeTruthy();
    const q = new URLSearchParams(sent[2].query);
    expect([q.get("action"), q.get("from"), q.get("to"), q.get("cursor")]).toEqual(["login_failed", "2026-11-01", "2026-11-30", null]);
  });

  it("shows the API's date error on the field", async () => {
    routeFetch({
      "GET /api/audit/logs": [json(200, { items: [], next_cursor: null }), apiError(422, "validation_failed", "Some fields are invalid.", { fields: { to: "The date range can be at most one year." } })],
    });
    await renderPage(load);
    await screen.findByText("No entries match.");
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-11-30" } });
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(await screen.findByText("The date range can be at most one year.")).toBeTruthy();
  });
});

describe("verify chain", () => {
  it("reports an intact chain with the count", async () => {
    const sent = routeFetch({
      "GET /api/audit/logs": json(200, { items: [], next_cursor: null }),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/audit/verify": json(200, { valid: true, checked: 3480 }),
    });
    await renderPage(load);
    fireEvent.click(screen.getByRole("button", { name: "Verify chain" }));
    expect(await screen.findByText("Chain intact — 3,480 entries checked")).toBeTruthy();
    expect(sent.find((s) => s.method === "POST")!.csrf).toBe("t");
  });

  it("reports the broken entry", async () => {
    routeFetch({
      "GET /api/audit/logs": json(200, { items: [], next_cursor: null }),
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/audit/verify": [json(200, { valid: false, checked: 41, broken_at_seq: 42 }), apiError(403, "forbidden", "You can't do that.")],
    });
    await renderPage(load);
    fireEvent.click(screen.getByRole("button", { name: "Verify chain" }));
    expect(await screen.findByText("Broken at entry #42")).toBeTruthy();
    expect(screen.queryByText(/Chain intact/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Verify chain" }));
    expect(await screen.findByText("You can't do that.")).toBeTruthy();
    expect(screen.queryByText(/Broken at entry/)).toBeNull();
  });
});
