import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api/errors";

import { me } from "./helpers";

const replace = vi.fn();
const endSession = vi.fn();
let pathname = "/dashboard";
let session: { data?: unknown; error?: unknown; isError?: boolean; refetch?: () => void } = {};

vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ replace }) }));
vi.mock("@/lib/session/session", () => ({ useSession: () => session }));
vi.mock("@/lib/session/end-session", () => ({ endSession: (...a: unknown[]) => endSession(...a) }));

const { RouteGuard } = await import("@/components/bank/RouteGuard");

const unauthenticated = new ApiError(401, "unauthenticated", "Please sign in to continue.");

function renderGuard() {
  render(
    <RouteGuard>
      <p>secret page</p>
    </RouteGuard>,
  );
}

beforeEach(() => {
  replace.mockReset();
  endSession.mockReset();
  pathname = "/dashboard";
});

describe("RouteGuard", () => {
  it("shows nothing of the page while the session loads", () => {
    session = {};
    renderGuard();
    expect(screen.queryByText("secret page")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Loading…");
  });

  it("shows the page to a session that may see it", () => {
    session = { data: me() };
    renderGuard();
    expect(screen.getByText("secret page")).toBeTruthy();
    expect(replace).not.toHaveBeenCalled();
  });

  it("sends a session elsewhere without showing the page", () => {
    pathname = "/staff";
    session = { data: me() };
    renderGuard();
    expect(screen.queryByText("secret page")).toBeNull();
    expect(replace).toHaveBeenCalledWith("/dashboard");
  });

  it("sends visitors without a session to sign in", () => {
    session = { error: unauthenticated, isError: true };
    renderGuard();
    expect(screen.queryByText("secret page")).toBeNull();
    expect(replace).toHaveBeenCalledWith("/login");
    expect(endSession).not.toHaveBeenCalled();
  });

  it("signs out everywhere when the session ends while the page is open", () => {
    session = { data: me(), error: unauthenticated, isError: true }; // a refetch got 401
    renderGuard();
    expect(screen.queryByText("secret page")).toBeNull();
    expect(endSession).toHaveBeenCalledWith("expired");
  });

  it("shows other failures with their request ID and a retry", () => {
    const refetch = vi.fn();
    session = { error: new ApiError(503, "internal", "Something went wrong. Please try again.", {}, "r-7"), isError: true, refetch };
    renderGuard();
    expect(screen.queryByText("secret page")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("Request ID: r-7");
    screen.getByRole("button", { name: "Try again" }).click();
    expect(refetch).toHaveBeenCalled();
  });
});
