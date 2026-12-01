import { render } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SESSION_CHANNEL } from "@/lib/session/channel";

const iso = (ms: number) => new Date(ms).toISOString();

// Another tab: a second BroadcastChannel on the same name.
const otherTabs: BroadcastChannel[] = [];
function otherTab() {
  const c = new BroadcastChannel(SESSION_CHANNEL);
  otherTabs.push(c);
  return c;
}
afterEach(() => {
  for (const c of otherTabs.splice(0)) c.close();
});

async function thisTab() {
  vi.resetModules();
  const endSession = vi.fn();
  vi.doMock("@/lib/session/end-session", () => ({ endSession }));
  const { SessionProvider } = await import("@/lib/session/session");
  const expiry = await import("@/lib/session/expiry");
  render(
    <SessionProvider>
      <p>page</p>
    </SessionProvider>,
  );
  return { endSession, expiry };
}

describe("cross-tab session", () => {
  it("signs this tab out when another tab signs out, without echoing it", async () => {
    const { endSession, expiry } = await thisTab();
    expiry.noteExpiry(iso(Date.now() + 5 * 60_000), iso(Date.now() + 30 * 60_000));

    otherTab().postMessage({ type: "signed-out" });

    await vi.waitFor(() => expect(endSession).toHaveBeenCalledExactlyOnceWith("signed-out", { tellOtherTabs: false }));
  });

  it("ignores another tab's sign-out when this tab has no session", async () => {
    const { endSession } = await thisTab();

    otherTab().postMessage({ type: "signed-out" });

    await new Promise((r) => setTimeout(r, 50));
    expect(endSession).not.toHaveBeenCalled();
  });

  it("ignores another tab's activity when this tab has no session", async () => {
    const { expiry } = await thisTab();

    otherTab().postMessage({ type: "expiry", idle: iso(Date.now() + 60_000), absolute: iso(Date.now() + 60_000) });

    await new Promise((r) => setTimeout(r, 50));
    expect(expiry.getExpiry()).toBeNull();
  });

  it("takes another tab's activity, so this tab's timer doesn't sign both out", async () => {
    const { expiry } = await thisTab();
    const absolute = Date.now() + 30 * 60_000;
    expiry.noteExpiry(iso(Date.now() + 5 * 60_000), iso(absolute));
    const later = Date.now() + 9 * 60_000;

    otherTab().postMessage({ type: "expiry", idle: iso(later), absolute: iso(absolute) });

    await vi.waitFor(() => expect(expiry.getExpiry()?.idle).toBe(Date.parse(iso(later))));
  });

  it("ignores malformed messages", async () => {
    const { endSession, expiry } = await thisTab();
    expiry.noteExpiry(iso(Date.now() + 5 * 60_000), iso(Date.now() + 30 * 60_000));
    const before = expiry.getExpiry();

    const tab = otherTab();
    tab.postMessage({ type: "expiry", idle: 123 });
    tab.postMessage("signed-out");
    tab.postMessage({ type: "something-else" });

    await new Promise((r) => setTimeout(r, 50));
    expect(endSession).not.toHaveBeenCalled();
    expect(expiry.getExpiry()).toEqual(before);
  });

  it("tells the other tabs when this tab's session is extended", async () => {
    const { expiry } = await thisTab();
    const received: unknown[] = [];
    otherTab().onmessage = (e) => received.push(e.data);

    const idle = iso(Date.now() + 5 * 60_000);
    const absolute = iso(Date.now() + 30 * 60_000);
    expiry.noteExpiry(idle, absolute);

    await vi.waitFor(() => expect(received).toEqual([{ type: "expiry", idle, absolute }]));
  });
});

describe("expiry store", () => {
  async function store() {
    vi.resetModules();
    return import("@/lib/session/expiry");
  }

  it("never moves the idle expiry back within one session", async () => {
    const s = await store();
    const abs = iso(Date.now() + 30 * 60_000);
    s.noteExpiry(iso(Date.now() + 5 * 60_000), abs);
    const later = s.getExpiry();
    s.noteExpiry(iso(Date.now() + 4 * 60_000), abs); // an older response arriving late
    expect(s.getExpiry()).toEqual(later);
  });

  it("replaces the values for a new session", async () => {
    const s = await store();
    s.noteExpiry(iso(Date.now() + 5 * 60_000), iso(Date.now() + 30 * 60_000));
    const idle = Date.now() + 2 * 60_000;
    const abs = Date.now() + 40 * 60_000;
    s.noteExpiry(iso(idle), iso(abs));
    expect(s.getExpiry()).toEqual({ idle: Date.parse(iso(idle)), absolute: Date.parse(iso(abs)) });
  });

  it("ignores values that aren't timestamps", async () => {
    const s = await store();
    s.noteExpiry("soon", "later");
    expect(s.getExpiry()).toBeNull();
  });
});
