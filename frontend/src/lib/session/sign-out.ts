import { api } from "@/lib/api/client";
import { ApiError, unwrap } from "@/lib/api/errors";

import { endSession } from "./end-session";

// signOut ends the session on the server, then everywhere in the browser.
// A failed user sign-out throws so the screen can say so (the cookie would
// still be valid). "timeout" (the server has expired it too) and "approved"
// (onboarding ends so the customer signs in again) sign out locally regardless.
export async function signOut(reason: "signed-out" | "timeout" | "approved" = "signed-out") {
  try {
    await unwrap(api.POST("/auth/logout"));
  } catch (err) {
    const alreadyGone = err instanceof ApiError && err.status === 401;
    if (reason === "signed-out" && !alreadyGone) throw err;
  }
  endSession(reason);
}
