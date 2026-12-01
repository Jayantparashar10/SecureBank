import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { csrf, json, noContent, renderPage, routeFetch, type Sent } from "./helpers";

// The notifications page and the bell's unread count.

vi.mock("next/navigation", () => ({ usePathname: () => "/notifications" }));

afterEach(() => {
  vi.useRealTimers();
});

const note = (over: object = {}) => ({
  id: "n-1",
  kind: "debit_alert",
  title: "Money sent",
  body: "₹50.25 was sent from account XXXXXXXX9012 (reference TXNABCDEFGHIJ). Balance: ₹9949.75.",
  read_at: null,
  created_at: "2026-11-30T05:40:00Z",
  ...over,
});
const page = (items: object[], unread: number, next: string | null = null) => json(200, { items, unread_count: unread, next_cursor: next });
const lists = (sent: Sent[]) => sent.filter((s) => s.method === "GET" && s.path === "/api/me/notifications");

describe("notifications page", () => {
  const load = () => import("@/app/(bank)/notifications/page");

  it("lists notifications as text, unread ones marked", async () => {
    routeFetch({
      "GET /api/me/notifications": page(
        [note(), note({ id: "n-2", kind: "credit_alert", title: "<img src=x onerror=alert(1)>", read_at: "2026-11-30T06:00:00Z" })],
        1,
      ),
    });
    await renderPage(load);
    const list = await screen.findByRole("list", { name: "Notifications" });
    const [first, second] = within(list).getAllByRole("listitem");
    expect(first.textContent).toContain("Unread: Money sent");
    expect(first.textContent).toContain("reference TXNABCDEFGHIJ");
    expect(within(first).getByRole("button", { name: "Mark as read" })).toBeTruthy();
    expect(within(second).getByText("<img src=x onerror=alert(1)>")).toBeTruthy(); // literal text
    expect(document.querySelector("img")).toBeNull();
    expect(within(second).queryByRole("button", { name: "Mark as read" })).toBeNull();
    expect(screen.getByText("1 unread")).toBeTruthy();
  });

  it("marks one as read and reads the list again", async () => {
    const sent = routeFetch({
      "GET /api/me/notifications": [page([note()], 1), page([note({ read_at: "2026-11-30T06:00:00Z" })], 0)],
      "GET /api/auth/csrf": csrf("t"),
      "POST /api/me/notifications/n-1/read": noContent(),
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Mark as read" }));
    expect(await screen.findByText("All read")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Mark as read" })).toBeNull();
    expect(sent.some((s) => s.method === "POST" && s.path === "/api/me/notifications/n-1/read" && s.csrf === "t")).toBe(true);
  });

  it("filters to unread ones", async () => {
    const sent = routeFetch({
      "GET /api/me/notifications": [page([note({ title: "Everything" })], 3), page([note({ id: "n-3", title: "Just unread" })], 3)],
    });
    await renderPage(load);
    await screen.findByText("Everything");
    fireEvent.click(screen.getByLabelText("Unread only"));
    expect(await screen.findByText("Just unread")).toBeTruthy();
    expect(new URLSearchParams(lists(sent)[0].query).get("unread_only")).toBeNull();
    expect(new URLSearchParams(lists(sent)[1].query).get("unread_only")).toBe("true");
  });

  it("loads more with the cursor", async () => {
    const sent = routeFetch({
      "GET /api/me/notifications": [page([note({ title: "First page" })], 1, "cur-1"), page([note({ id: "n-4", title: "Second page" })], 1)],
    });
    await renderPage(load);
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Second page")).toBeTruthy();
    expect(screen.getByText("First page")).toBeTruthy();
    expect(new URLSearchParams(lists(sent)[1].query).get("cursor")).toBe("cur-1");
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
  });
});

describe("notifications bell", () => {
  const load = (poll = true) => async () => {
    const { NotificationsNavLabel } = await import("@/components/bank/NotificationsNavLabel");
    return { default: () => <NotificationsNavLabel poll={poll} /> };
  };

  it("shows the unread count, read with limit=1, and nothing when all are read", async () => {
    const sent = routeFetch({ "GET /api/me/notifications": [page([note()], 3), page([], 0)] });
    const client = await renderPage(load());
    expect((await screen.findByTestId("unread-count")).textContent).toBe("3 unread");
    expect(new URLSearchParams(lists(sent)[0].query).get("limit")).toBe("1");
    await act(() => client.invalidateQueries({ queryKey: ["notifications"] }));
    await waitFor(() => expect(screen.queryByTestId("unread-count")).toBeNull());
  });

  it("polls every 60 s while the tab is visible, not while it is hidden", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
    const sent = routeFetch({ "GET /api/me/notifications": [page([], 1), page([], 2), page([], 3)] });
    await renderPage(load());
    await act(() => vi.advanceTimersByTimeAsync(10));
    expect(screen.getByTestId("unread-count").textContent).toBe("1 unread");

    await act(() => vi.advanceTimersByTimeAsync(60_000));
    expect(screen.getByTestId("unread-count").textContent).toBe("2 unread");
    expect(lists(sent)).toHaveLength(2);

    const { focusManager } = await import("@tanstack/react-query");
    act(() => focusManager.setFocused(false)); // the tab is hidden
    await act(() => vi.advanceTimersByTimeAsync(180_000));
    expect(lists(sent)).toHaveLength(2);
    act(() => focusManager.setFocused(undefined));
  });

  it("doesn't poll for a session that isn't full", async () => {
    const sent = routeFetch({ "GET /api/me/notifications": page([], 1) });
    await renderPage(load(false));
    await act(() => new Promise((r) => setTimeout(r, 50)));
    expect(lists(sent)).toHaveLength(0);
  });
});
