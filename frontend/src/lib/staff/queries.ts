import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";

// Staff reads, all under ["staff", …] so one invalidation refreshes them.

export type KYCStatus = components["schemas"]["KYCStatus"];
export type RequestStatus = components["schemas"]["StaffRequestStatus"];
export type RequestType = components["schemas"]["StaffRequestType"];

const PAGE = 20;

export function useStaffSummary() {
  return useQuery({ queryKey: ["staff", "summary"], queryFn: () => unwrap(api.GET("/staff/summary")) });
}

export function useKYCQueue(status: KYCStatus) {
  return useInfiniteQuery({
    queryKey: ["staff", "kyc", status],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => unwrap(api.GET("/staff/kyc", { params: { query: { status, cursor: pageParam, limit: PAGE } } })),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export function useKYC(id: string) {
  return useQuery({
    queryKey: ["staff", "kyc-detail", id],
    queryFn: () => unwrap(api.GET("/staff/kyc/{kyc_id}", { params: { path: { kyc_id: id } } })),
  });
}

// Every lookup is audited (customer_viewed), so it runs only when asked.
export function useCustomer(customerId: string | null) {
  return useQuery({
    queryKey: ["staff", "customer", customerId],
    enabled: !!customerId,
    queryFn: () => unwrap(api.GET("/staff/customers", { params: { query: { customer_id: customerId! } } })),
    staleTime: Infinity,
  });
}

export function useRequests(status: RequestStatus) {
  return useInfiniteQuery({
    queryKey: ["staff", "requests", status],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => unwrap(api.GET("/staff/requests", { params: { query: { status, cursor: pageParam, limit: PAGE } } })),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export function useHeldTransfers() {
  return useInfiniteQuery({
    queryKey: ["staff", "held"],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => unwrap(api.GET("/staff/transfers/held", { params: { query: { cursor: pageParam, limit: PAGE } } })),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export type EventFilter = { type: string; reason: string; from: string; to: string };

export function useSecurityEvents(f: EventFilter) {
  return useInfiniteQuery({
    queryKey: ["staff", "security-events", f],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/staff/security-events", {
          params: {
            query: {
              type: f.type || undefined,
              reason: f.reason || undefined,
              from: f.from || undefined,
              to: f.to || undefined,
              cursor: pageParam,
              limit: PAGE,
            },
          },
        }),
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export const DOC_TYPES: Record<string, string> = { national_id: "National ID card", passport: "Passport", driving_licence: "Driving licence" };
export const REQUEST_TYPES: Record<RequestType, string> = {
  freeze_account: "Freeze account",
  unfreeze_account: "Unfreeze account",
  cash_deposit: "Cash deposit",
  reset_authenticator: "Reset authenticator",
};
export const HOLD_REASONS: Record<string, string> = {
  new_payee: "Large transfer to a payee added in the last 24 hours",
  most_of_balance: "More than 80% of the balance",
  new_device: "Large transfer soon after a new-device sign-in",
};
