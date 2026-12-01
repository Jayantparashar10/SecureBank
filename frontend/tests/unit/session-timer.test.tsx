import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { csrf, fakeFetch, json } from "./helpers";

const MIN = 60_000;
const iso = (ms: number) => new Date(ms).toISOString();

// Fake timers: the clock only moves when the test says so.
async function advance(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

// until advances the fake clock in small async steps (letting promises settle)
// until check passes; at most 1 s of fake time.
async function until(check: () => void) {
  for (let i = 0; ; i++) {
    await advance(10);
    try {
      check();
      return;
    } catch (err) {
      if (i >= 100) throw err;
    }
  }
}

async function setup() {
  vi.resetModules();
  const signOut = vi.fn(async () => {});
  vi.doMock("@/lib/session/sign-out", () => ({ signOut }));
  const { SessionTimer } = await import("@/components/bank/SessionTimer");
  const expiry = await import("@/lib/session/expiry");
  const start = Date.now();
  // As GET /auth/me reports it right after sign-in.
  expiry.noteExpiry(iso(start + 5 * MIN), iso(start + 30 * MIN));
  render(<SessionTimer />);
  return { signOut, expiry, start };
}

const dialog = () => screen.queryByRole("alertdialog");
const notice = () => screen.queryByRole("status");

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-11-30T10:00:00Z"));
});
afterEach(() => {
  vi.useRealTimers();
});

describe("SessionTimer", () => {
  it("warns at 4:00 idle and signs out at 5:00", async () => {
    const { signOut } = await setup();

    await advance(4 * MIN - 1000);
    expect(dialog()).toBeNull();

    await advance(1000);
    expect(dialog()).not.toBeNull();
    expect(dialog()?.textContent).toContain("signed out in 1:00");

    await advance(59_000);
    expect(dialog()?.textContent).toContain("signed out in 0:01");
    expect(signOut).not.toHaveBeenCalled();

    await advance(1000);
    expect(signOut).toHaveBeenCalledExactlyOnceWith("timeout");
    expect(dialog()).toBeNull();

    await advance(10_000);
    expect(signOut).toHaveBeenCalledOnce();
  });

  it("'Stay signed in' extends the session to the server's new expiry", async () => {
    const start = Date.now(); // the clock is frozen until advanced
    // Before the client loads: openapi-fetch keeps the fetch it finds at load time.
    const sent = fakeFetch(
      csrf("t1"),
      json(200, { idle_expires_at: iso(start + 9 * MIN), absolute_expires_at: iso(start + 30 * MIN) }),
    );
    const { signOut } = await setup();
    await advance(4 * MIN);

    fireEvent.click(screen.getByRole("button", { name: "Stay signed in" }));
    await until(() => expect(dialog()).toBeNull());

    expect(sent.map((s) => `${s.method} ${s.path} ${s.csrf}`)).toContain("POST /api/auth/session/keepalive t1");
    await advance(4 * MIN); // 8:00: a minute before the new expiry
    expect(dialog()).not.toBeNull();
    expect(signOut).not.toHaveBeenCalled();
  });

  it("keeps the dialog open and shows the error when the keepalive fails", async () => {
    fakeFetch(csrf("t1"), json(500, { error: { code: "internal", message: "Something went wrong. Please try again." }, request_id: "r-9" }));
    await setup();
    await advance(4 * MIN);

    fireEvent.click(screen.getByRole("button", { name: "Stay signed in" }));

    await until(() => expect(dialog()?.textContent).toContain("Request ID: r-9"));
    expect(screen.getByRole("button", { name: "Stay signed in" })).not.toHaveProperty("disabled", true);
  });

  it("'Sign out' in the dialog signs out", async () => {
    const { signOut } = await setup();
    await advance(4 * MIN);

    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await advance(0);

    expect(signOut).toHaveBeenCalledExactlyOnceWith();
  });

  it("follows activity reported by any response", async () => {
    const { signOut, expiry, start } = await setup();

    await advance(3 * MIN);
    expiry.noteExpiry(iso(start + 8 * MIN), iso(start + 30 * MIN)); // e.g. X-Session-Idle-Expires on a poll
    await advance(2 * MIN); // 5:00
    expect(dialog()).toBeNull();
    expect(signOut).not.toHaveBeenCalled();

    await advance(2 * MIN); // 7:00
    expect(dialog()).not.toBeNull();
  });

  it("warns 2 minutes before the absolute limit, offers no extension, and signs out at 30:00", async () => {
    const { signOut, expiry, start } = await setup();
    const active = async (until: number) => {
      // Activity every 3 minutes keeps the idle timer away; the server caps it at the deadline.
      while (Date.now() - start < until) {
        await advance(3 * MIN);
        const now = Date.now();
        expiry.noteExpiry(iso(Math.min(now + 5 * MIN, start + 30 * MIN)), iso(start + 30 * MIN));
      }
    };

    await active(27 * MIN);
    await advance(Date.now() - start < 28 * MIN ? start + 28 * MIN - 1000 - Date.now() : 0);
    expect(notice()).toBeNull();

    await advance(1000); // 28:00
    expect(notice()?.textContent).toContain("can't be extended");
    expect(dialog()).toBeNull(); // the idle expiry is capped at the deadline: staying can't help

    await advance(90_000); // 29:30: the capped idle expiry is 30 s away, yet no "Stay" dialog
    expect(dialog()).toBeNull();
    expect(notice()).not.toBeNull();
    await advance(30_000 - 1000);
    expect(signOut).not.toHaveBeenCalled();
    await advance(1000); // 30:00
    expect(signOut).toHaveBeenCalledExactlyOnceWith("timeout");
  });

  it("shows nothing without a session", async () => {
    vi.resetModules();
    const { SessionTimer } = await import("@/components/bank/SessionTimer");
    render(<SessionTimer />);
    await advance(60 * MIN);
    expect(dialog()).toBeNull();
    expect(notice()).toBeNull();
  });
});
