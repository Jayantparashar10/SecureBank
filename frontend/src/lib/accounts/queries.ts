import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";

// Reads for the dashboard and account pages. Amounts stay strings (lib/money).

export function useAccounts() {
  return useQuery({ queryKey: ["accounts"], queryFn: () => unwrap(api.GET("/accounts")) });
}

export function useAccount(id: string) {
  return useQuery({
    queryKey: ["accounts", id],
    queryFn: () => unwrap(api.GET("/accounts/{account_id}", { params: { path: { account_id: id } } })),
  });
}

// India dates (YYYY-MM-DD); empty means the API's default (to: today, from: a year before).
export type Range = { from: string; to: string };

export function useTransactions(id: string, range: Range, pageSize: number) {
  return useInfiniteQuery({
    queryKey: ["accounts", id, "transactions", range, pageSize],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/accounts/{account_id}/transactions", {
          params: {
            path: { account_id: id },
            query: { from: range.from || undefined, to: range.to || undefined, cursor: pageParam, limit: pageSize },
          },
        }),
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export function useLimits() {
  return useQuery({ queryKey: ["limits"], queryFn: () => unwrap(api.GET("/limits")) });
}

// The CSV download is a plain link: the browser sends the session cookie.
export function statementURL(id: string, range: Range): string {
  const q = new URLSearchParams();
  if (range.from) q.set("from", range.from);
  if (range.to) q.set("to", range.to);
  const query = q.toString();
  return `/api/accounts/${encodeURIComponent(id)}/statement.csv${query ? `?${query}` : ""}`;
}
