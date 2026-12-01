"use client";

import { usePathname, useRouter } from "next/navigation";
import { useEffect } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { ApiError } from "@/lib/api/errors";
import { decide } from "@/lib/session/access";
import { endSession } from "@/lib/session/end-session";
import { useSession } from "@/lib/session/session";

// RouteGuard shows the page only to the sessions the routes table allows, and
// sends everyone else where they belong. Convenience only: the API
// refuses the same requests whatever the browser shows.
export function RouteGuard({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const session = useSession();

  const signedOut = session.error instanceof ApiError && session.error.status === 401;
  const hadSession = session.data !== undefined;
  const decision = signedOut ? decide(pathname, null) : session.data ? decide(pathname, session.data) : null;
  const redirect = decision && !decision.allow ? decision.redirect : null;

  useEffect(() => {
    // The session ended while this page was open (a refetch got 401): sign out everywhere.
    if (signedOut && hadSession) endSession("expired");
    else if (redirect) router.replace(redirect);
  }, [signedOut, hadSession, redirect, router]);

  if (session.isError && !signedOut) return <ErrorNotice error={session.error} onRetry={() => void session.refetch()} />;
  if (!decision || redirect) {
    return (
      <p role="status" className="p-6 text-sm text-muted-foreground">
        Loading…
      </p>
    );
  }
  return children;
}
