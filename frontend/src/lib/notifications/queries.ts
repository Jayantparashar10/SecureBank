import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";

export const UNREAD_POLL_MS = 60_000;

// The unread count for the bell, read every 60 s while the tab is visible
// (TanStack Query skips interval refetches in a hidden tab). Each read also
// keeps the session alive.
export function useUnreadCount(enabled: boolean) {
  return useQuery({
    queryKey: ["notifications", "unread"],
    enabled,
    queryFn: async () => (await unwrap(api.GET("/me/notifications", { params: { query: { limit: 1 } } }))).unread_count,
    refetchInterval: UNREAD_POLL_MS,
    refetchIntervalInBackground: false,
  });
}

export function useNotifications(unreadOnly: boolean) {
  return useInfiniteQuery({
    queryKey: ["notifications", "list", unreadOnly],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/me/notifications", {
          params: { query: { cursor: pageParam, limit: 20, ...(unreadOnly ? { unread_only: true } : {}) } },
        }),
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}
