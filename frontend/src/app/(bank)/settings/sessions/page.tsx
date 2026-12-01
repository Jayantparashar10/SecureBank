"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { Section } from "@/components/settings/fields";
import { SettingsNav } from "@/components/settings/SettingsNav";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import { formatDateTime } from "@/lib/format";
import { signOut } from "@/lib/session/sign-out";
import { useDevices, useLoginHistory, useSessions } from "@/lib/settings/queries";

const OUTCOMES: Record<string, string> = {
  success: "Signed in",
  bad_password: "Wrong password",
  bad_totp: "Wrong authenticator code",
  locked: "Refused: sign-in locked",
  captcha_failed: "Refused: CAPTCHA failed",
};

export default function SessionsSettingsPage() {
  return (
    <div className="mx-auto grid w-full max-w-2xl gap-6">
      <h1 className="text-2xl font-semibold">Settings</h1>
      <SettingsNav />
      <Sessions />
      <Devices />
      <LoginHistory />
    </div>
  );
}

// useAction runs one row's action at a time and keeps its error.
function useAction(invalidate: string) {
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  async function run(id: string, call: () => Promise<unknown>) {
    setError(null);
    setBusy(id);
    try {
      await call();
      await queryClient.invalidateQueries({ queryKey: [invalidate] });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  }
  return { busy, error, run };
}

function Sessions() {
  const sessions = useSessions();
  const action = useAction("sessions");
  return (
    <Section id="sessions" title="Signed-in sessions" description="You can be signed in in one place at a time; a new sign-in ends the previous session.">
      {action.error !== null && <ErrorNotice error={action.error} />}
      {sessions.isError ? (
        <ErrorNotice error={sessions.error} onRetry={() => void sessions.refetch()} />
      ) : !sessions.data ? (
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : (
        <ul aria-label="Sessions" className="divide-y rounded-lg border">
          {sessions.data.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 p-3 text-sm">
              <div className="grid gap-0.5">
                <p className="font-medium">
                  {s.device_label} {s.current && <span className="text-xs font-normal text-muted-foreground">(this session)</span>}
                </p>
                <p className="text-muted-foreground">
                  {s.ip} · signed in {formatDateTime(s.created_at)} · last active {formatDateTime(s.last_seen_at)}
                </p>
              </div>
              {s.current ? (
                <Button size="sm" variant="outline" onClick={() => void signOut()}>
                  Sign out
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={action.busy === s.id}
                  onClick={() => void action.run(s.id, () => unwrap(api.DELETE("/me/sessions/{session_id}", { params: { path: { session_id: s.id } } })))}
                >
                  End session
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function Devices() {
  const devices = useDevices();
  const action = useAction("devices");
  return (
    <Section id="devices" title="Remembered devices" description="A sign-in from a device that isn't listed here sends you an alert. Forget a device you no longer use.">
      {action.error !== null && <ErrorNotice error={action.error} />}
      {devices.isError ? (
        <ErrorNotice error={devices.error} onRetry={() => void devices.refetch()} />
      ) : !devices.data ? (
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : devices.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">No remembered devices.</p>
      ) : (
        <ul aria-label="Devices" className="divide-y rounded-lg border">
          {devices.data.map((d) => (
            <li key={d.id} className="flex flex-wrap items-center justify-between gap-3 p-3 text-sm">
              <div className="grid gap-0.5">
                <p className="font-medium">{d.label}</p>
                <p className="text-muted-foreground">
                  First seen {formatDateTime(d.first_seen_at)} · last seen {formatDateTime(d.last_seen_at)}
                </p>
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={action.busy === d.id}
                onClick={() => void action.run(d.id, () => unwrap(api.DELETE("/me/devices/{device_id}", { params: { path: { device_id: d.id } } })))}
              >
                Forget
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function LoginHistory() {
  const history = useLoginHistory();
  const items = history.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <Section id="login-history" title="Sign-in history" description="Every attempt to sign in with your customer ID, newest first.">
      {history.isError ? (
        <ErrorNotice error={history.error} onRetry={() => void history.refetch()} />
      ) : !history.data ? (
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">No sign-ins yet.</p>
      ) : (
        <>
          <ul aria-label="Sign-in history" className="divide-y rounded-lg border">
            {items.map((h, i) => (
              <li key={`${h.at}-${i}`} className="flex flex-wrap justify-between gap-2 p-3 text-sm">
                <span className={h.outcome === "success" ? "font-medium" : "font-medium text-destructive"}>{OUTCOMES[h.outcome] ?? h.outcome}</span>
                <span className="text-muted-foreground">
                  {formatDateTime(h.at)} · {h.ip} · {h.device_label}
                </span>
              </li>
            ))}
          </ul>
          {history.hasNextPage && (
            <Button variant="outline" onClick={() => void history.fetchNextPage()} disabled={history.isFetchingNextPage}>
              {history.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          )}
        </>
      )}
    </Section>
  );
}
