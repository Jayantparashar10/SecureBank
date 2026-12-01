import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { ErrorPage } from "@/components/bank/ErrorPage";
import { ApiError } from "@/lib/api/errors";

// The error boundary's page shows a generic message and an ID, never the
// error's own message or stack.
describe("error page", () => {
  it("shows the API's request ID", () => {
    const err = new ApiError(500, "internal", "pq: relation users does not exist", {}, "req-42");
    render(<ErrorPage error={err} retry={() => {}} />);
    expect(screen.getByRole("alert").textContent).toContain("Request ID: req-42");
    expect(document.body.textContent).not.toContain("relation users");
  });

  it("shows a server error's digest, not its message or stack", () => {
    const err = Object.assign(new Error("secret detail"), { digest: "1234567890" });
    render(<ErrorPage error={err} retry={() => {}} />);
    expect(screen.getByText("1234567890")).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/secret detail|at .*\(/);
  });

  it("handles a thrown non-Error and retries", () => {
    const retry = vi.fn();
    render(<ErrorPage error={"boom"} retry={retry} />);
    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeTruthy();
    expect(screen.queryByText(/ID:/)).toBeNull();
    expect(document.body.textContent).not.toContain("boom");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(retry).toHaveBeenCalledOnce();
  });
});
