import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";

export function useProfile() {
  return useQuery({ queryKey: ["profile"], queryFn: () => unwrap(api.GET("/me/profile")) });
}

export function useSessions() {
  return useQuery({ queryKey: ["sessions"], queryFn: () => unwrap(api.GET("/me/sessions")) });
}

export function useDevices() {
  return useQuery({ queryKey: ["devices"], queryFn: () => unwrap(api.GET("/me/devices")) });
}

export function useLoginHistory() {
  return useInfiniteQuery({
    queryKey: ["login-history"],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => unwrap(api.GET("/me/login-history", { params: { query: { cursor: pageParam, limit: 20 } } })),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}
