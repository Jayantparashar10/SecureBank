import { useInfiniteQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";

export type AuditFilter = { action: string; from: string; to: string };

// The audit log, newest first, 50 entries a page.
export function useAuditLog(f: AuditFilter) {
  return useInfiniteQuery({
    queryKey: ["audit", "logs", f],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/audit/logs", {
          params: { query: { action: f.action || undefined, from: f.from || undefined, to: f.to || undefined, cursor: pageParam, limit: 50 } },
        }),
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}
