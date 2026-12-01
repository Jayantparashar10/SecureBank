import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";

export type Payee = components["schemas"]["Payee"];

// The customer's payees. While one is cooling, the list is read again just
// after its active_at, so "active" always comes from the server (which
// decides it), not from the browser's clock.
export function usePayees() {
  return useQuery({
    queryKey: ["payees"],
    queryFn: () => unwrap(api.GET("/payees")),
    refetchInterval: (query) => {
      const times = (query.state.data ?? [])
        .filter((p) => p.status === "cooling" && p.active_at)
        .map((p) => Date.parse(p.active_at!));
      return times.length ? Math.max(1000, Math.min(...times) - Date.now() + 1000) : false;
    },
  });
}

// Only an active payee can be paid (the API refuses the rest with 409).
export const payable = (p: Payee) => p.status === "active";
