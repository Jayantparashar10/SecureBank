import { describe, expect, it } from "vitest";

import { ApiError } from "@/lib/api/errors";
import { getQueryClient } from "@/lib/api/query-client";

describe("query client", () => {
  const defaults = getQueryClient().getDefaultOptions();
  const retry = defaults.queries?.retry as (failures: number, err: unknown) => boolean;

  it("retries reads after a network failure or a 5xx, at most twice", () => {
    expect(retry(0, new ApiError(0, "network", "x"))).toBe(true);
    expect(retry(1, new ApiError(503, "internal", "x"))).toBe(true);
    expect(retry(2, new ApiError(503, "internal", "x"))).toBe(false);
  });

  it.each([401, 403, 404, 409, 422, 423, 429])("never retries a %i", (status) => {
    expect(retry(0, new ApiError(status, "conflict", "x"))).toBe(false);
  });

  it("never retries writes", () => {
    expect(defaults.mutations?.retry).toBe(false);
  });

  it("is one cache per tab", () => {
    expect(getQueryClient()).toBe(getQueryClient());
  });
});
