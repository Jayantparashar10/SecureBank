"use client";

import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import { getQueryClient } from "@/lib/api/query-client";

import { listen } from "./channel";
import { endSession } from "./end-session";
import { getExpiry, noteExpiry } from "./expiry";

export const SESSION_KEY = ["auth", "me"] as const;

// useSession reads GET /auth/me: who is signed in, at which level, and until when.
// A 401 means no onboarding or full session (anonymous or pre-2FA).
// Fetched once, then only by refreshSession: a refetch on focus could move the
// guard on while a page still shows a one-time screen (customer ID, recovery codes).
export function useSession() {
  return useQuery({ queryKey: SESSION_KEY, staleTime: Infinity, queryFn: readMe });
}

async function readMe() {
  const me = await unwrap(api.GET("/auth/me"));
  noteExpiry(me.idle_expires_at, me.absolute_expires_at);
  return me;
}

// fetchSession reads the session now (after a sign-in) and caches it for the guard.
export function fetchSession() {
  return getQueryClient().fetchQuery({ queryKey: SESSION_KEY, queryFn: readMe, staleTime: 0 });
}

// refreshSession re-reads the session after a step that changes it; the route
// guard then sends the user where they now belong (the next onboarding step).
export function refreshSession() {
  return getQueryClient().invalidateQueries({ queryKey: SESSION_KEY });
}

// SessionProvider keeps this tab in step with the others: another tab's
// activity extends this tab's timer, and another tab's sign-out signs this one
// out too. Tabs without a session ignore both.
export function SessionProvider({ children }: { children: React.ReactNode }) {
  useEffect(
    () =>
      listen((msg) => {
        if (msg.type === "expiry") noteExpiry(msg.idle, msg.absolute, true);
        else if (getExpiry() !== null) endSession("signed-out", { tellOtherTabs: false });
      }),
    [],
  );
  return children;
}
