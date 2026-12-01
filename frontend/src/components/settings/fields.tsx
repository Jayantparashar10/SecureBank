"use client";

import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, unwrap } from "@/lib/api/errors";
import { formatCountdown } from "@/lib/format";
import { useNow } from "@/lib/use-now";
import { PATTERNS } from "@/lib/validation/rules";

const RESEND_SPACING_MS = 60_000; // the API's 60 s between codes

type InputProps = React.ComponentProps<"input">;

export const codeRule = { validate: (v: string) => PATTERNS.otp.test(v) || "Enter the 6-digit code." };

// A fresh authenticator code: each one is used up once accepted.
export function AuthenticatorCodeField({ error, ...input }: InputProps & { error?: string }) {
  return (
    <TextField
      label="Authenticator code"
      hint="The current 6-digit code from your authenticator app."
      inputMode="numeric"
      autoComplete="one-time-code"
      maxLength={6}
      error={error}
      {...input}
    />
  );
}

type EmailCodeProps = InputProps & {
  purpose: "change_password" | "change_pin";
  emailMasked?: string;
  sent: boolean;
  onChallenge: (challengeId: string) => void;
  error?: string;
};

// "Send code" plus the field for the code emailed for a settings change. The
// button waits 60 s between codes (or the API's Retry-After).
export function EmailCodeField({ purpose, emailMasked, sent, onChallenge, error, ...input }: EmailCodeProps) {
  const now = useNow();
  const [nextSendAt, setNextSendAt] = useState(0);
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<unknown>(null);
  const waitMs = nextSendAt - now;

  async function send() {
    setSendError(null);
    setSending(true);
    try {
      const res = await unwrap(api.POST("/me/otp", { body: { purpose } }));
      setNextSendAt(Date.now() + RESEND_SPACING_MS);
      onChallenge(res.challenge_id);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429 && err.retryAfter) setNextSendAt(Date.now() + err.retryAfter * 1000);
      setSendError(err);
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-40 flex-1">
          <TextField
            label="Code from the email"
            hint={sent ? `Sent to ${emailMasked ?? "your email"}. It works for 5 minutes.` : "Send a code to your email first."}
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            error={error}
            {...input}
          />
        </div>
        <Button type="button" variant="outline" onClick={() => void send()} disabled={sending || waitMs > 0}>
          {sent ? "Send a new code" : "Send code"}
          {waitMs > 0 && ` (${formatCountdown(waitMs)})`}
        </Button>
      </div>
      {sendError !== null && <ErrorNotice error={sendError} />}
    </div>
  );
}

export function Section({ id, title, description, danger, children }: { id: string; title: string; description?: React.ReactNode; danger?: boolean; children: React.ReactNode }) {
  return (
    <section
      id={id}
      aria-labelledby={`${id}-heading`}
      className={`grid gap-4 rounded-lg border p-4 ${danger ? "border-destructive/40" : ""}`}
    >
      <div className="grid gap-1">
        <h2 id={`${id}-heading`} className={`font-medium ${danger ? "text-destructive" : ""}`}>
          {title}
        </h2>
        {description && <p className="text-sm text-muted-foreground">{description}</p>}
      </div>
      {children}
    </section>
  );
}

export function Done({ children }: { children: React.ReactNode }) {
  return (
    <p role="status" className="rounded-lg border border-emerald-600/30 px-3 py-2 text-sm">
      {children}
    </p>
  );
}
