"use client";

import { X } from "lucide-react";
import { useEffect, useState } from "react";

import { formatDateTime } from "@/lib/format";
import { clearSignInNotice, signInNotice } from "@/lib/session/sign-in";
import { useSession } from "@/lib/session/session";

export const NEW_DEVICE_NOTICE_MS = 10_000;

// PreviousSignIn: when and from where the sign-in before this session was, so
// the user can spot one that wasn't them. From GET /auth/me, so it stays for
// the whole session; full sessions only.
export function PreviousSignIn() {
  const { data: me } = useSession();
  if (me?.auth_level !== "full") return null;
  const prev = me.previous_login;
  return (
    <p className="text-sm text-muted-foreground">
      {prev
        ? `Last sign-in: ${formatDateTime(prev.at)} from ${prev.ip}. Not you? Change your password and contact us.`
        : "Welcome! This is your first sign-in."}
    </p>
  );
}

// NewDeviceNotice: shown once, for a while, right after a sign-in from a new
// device (the API also emails about it).
export function NewDeviceNotice() {
  const [notice] = useState(signInNotice);
  const [show, setShow] = useState(notice?.newDevice ?? false);

  useEffect(() => {
    clearSignInNotice(); // once: a later page load doesn't show it again
    if (!notice?.newDevice) return;
    const t = setTimeout(() => setShow(false), NEW_DEVICE_NOTICE_MS);
    return () => clearTimeout(t);
  }, [notice]);

  if (!show) return null;
  return (
    <div
      role="status"
      className="fixed right-4 bottom-4 left-4 z-50 flex items-start gap-3 rounded-lg border bg-background p-3 text-sm shadow-lg sm:left-auto sm:max-w-sm"
    >
      <p className="flex-1">New device: we&apos;ve emailed you about this sign-in.</p>
      <button type="button" aria-label="Dismiss" onClick={() => setShow(false)} className="rounded-sm p-0.5">
        <X className="size-4" />
      </button>
    </div>
  );
}
