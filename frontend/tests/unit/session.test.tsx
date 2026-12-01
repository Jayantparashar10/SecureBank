import { act, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { fakeFetch, json, me, renderPage } from "./helpers";

// The session is read once and then only on purpose (refreshSession): a refetch
// on window focus would let the guard move on while a page still shows the new
// customer ID or the recovery codes, which are shown only once.
describe("useSession", () => {
  async function show() {
    let session!: typeof import("@/lib/session/session");
    let focus!: typeof import("@tanstack/react-query").focusManager;
    await renderPage(
      async () => ({
        default: function Name() {
          const { data } = session.useSession();
          return <p>{data ? `${data.user.full_name} ${data.onboarding_step}` : "loading"}</p>;
        },
      }),
      async () => {
        session = await import("@/lib/session/session");
        focus = (await import("@tanstack/react-query")).focusManager;
      },
    );
    return { session, focus };
  }

  it("isn't re-read when the window regains focus", async () => {
    const sent = fakeFetch(json(200, me({ auth_level: "onboarding", onboarding_step: "verify_email" })));
    const { focus } = await show();
    await screen.findByText("Asha Rao verify_email");

    act(() => {
      focus.setFocused(false);
      focus.setFocused(true);
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(sent).toHaveLength(1);
  });

  it("is re-read by refreshSession", async () => {
    const sent = fakeFetch(
      json(200, me({ auth_level: "onboarding", onboarding_step: "verify_email" })),
      json(200, me({ auth_level: "onboarding", onboarding_step: "totp_setup" })),
    );
    const { session } = await show();
    await screen.findByText("Asha Rao verify_email");

    await act(() => session.refreshSession());
    expect(await screen.findByText("Asha Rao totp_setup")).toBeTruthy();
    expect(sent).toHaveLength(2);
  });
});
