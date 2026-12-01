"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { NotificationsNavLabel } from "@/components/bank/NotificationsNavLabel";
import { SessionTimer } from "@/components/bank/SessionTimer";
import { NewDeviceNotice, PreviousSignIn } from "@/components/bank/SignInNotice";
import { Button } from "@/components/ui/button";
import { navFor } from "@/lib/session/access";
import { useSession } from "@/lib/session/session";
import { signOut } from "@/lib/session/sign-out";

// AppShell is the frame of every signed-in page: role-aware navigation (none
// during onboarding), the sign-out button and the session timer. Render it
// inside RouteGuard, which guarantees a session.
export function AppShell({ children, showNav = true }: { children: React.ReactNode; showNav?: boolean }) {
  const pathname = usePathname();
  const { data: me } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function onSignOut() {
    setBusy(true);
    setError(null);
    try {
      await signOut();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  const nav = me && showNav ? navFor(me.user.role) : [];

  return (
    <div className="flex min-h-full flex-1 flex-col">
      <SessionTimer />
      <header className="border-b">
        <div className="mx-auto flex w-full max-w-5xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <span className="font-semibold">SecureBank</span>
          {nav.length > 0 && (
            <nav aria-label="Main" className="order-last w-full sm:order-none sm:w-auto">
              <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
                {nav.map((item) => {
                  const current = pathname === item.href || pathname.startsWith(item.href + "/");
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        prefetch={false}
                        aria-current={current ? "page" : undefined}
                        className="rounded-sm text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring aria-[current=page]:font-medium aria-[current=page]:text-foreground"
                      >
                        {item.href === "/notifications" ? <NotificationsNavLabel poll={me?.auth_level === "full"} /> : item.label}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </nav>
          )}
          <div className="ml-auto flex items-center gap-3 text-sm">
            {me && <span className="text-muted-foreground">{me.user.full_name}</span>}
            <Button variant="outline" size="sm" onClick={onSignOut} disabled={busy}>
              Sign out
            </Button>
          </div>
        </div>
        {error !== null && (
          <div className="mx-auto w-full max-w-5xl px-4 pb-3">
            <ErrorNotice error={error} />
          </div>
        )}
      </header>
      <main className="mx-auto grid w-full max-w-5xl flex-1 content-start gap-6 px-4 py-6">
        <NewDeviceNotice />
        <PreviousSignIn />
        {children}
      </main>
    </div>
  );
}
