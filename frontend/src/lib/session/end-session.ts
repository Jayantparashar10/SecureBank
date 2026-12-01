import { resetCsrf } from "@/lib/api/csrf";
import { getQueryClient } from "@/lib/api/query-client";

import { broadcast } from "./channel";
import { clearExpiry } from "./expiry";

export type EndReason = "expired" | "timeout" | "signed-out" | "approved" | "frozen";

let ending = false;

// endSession runs when the session is gone: a 401, the timer reaching zero,
// signing out, or another tab doing so. It clears everything the tab holds,
// tells the other tabs (unless the news came from one), and goes to the
// sign-in page.
export function endSession(reason: EndReason, { tellOtherTabs = true } = {}) {
  if (ending) return; // several requests can fail with 401 at once
  ending = true;
  getQueryClient().clear();
  resetCsrf();
  clearExpiry();
  if (tellOtherTabs) broadcast({ type: "signed-out" });
  // A full page load on purpose: it drops every piece of in-memory state, not
  // just the query cache, and this runs outside React (no router here).
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  window.location.assign(`/login?reason=${reason}`);
}
