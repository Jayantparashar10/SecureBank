"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { RecoveryCodes } from "@/components/bank/RecoveryCodes";
import { StepHeading } from "@/components/bank/StepHeading";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { otpField } from "@/lib/validation/rules";

type Enrolment = components["schemas"]["TOTPEnrolment"];
type Confirmed = components["schemas"]["TOTPConfirmed"];

type Props = {
  step?: number; // onboarding's step number; none for a re-enrolment at sign-in
  onConfirmed?: (res: Confirmed) => void; // right after the confirm, before the codes are saved
  onDone: () => void; // after "I have saved these" → Continue
  onConflict?: () => void; // 409: already set up (in another tab)
};
const schema = z.object({ code: otpField });

// Authenticator setup: QR code and key, the first code, then the recovery
// codes. Used by onboarding and by re-enrolment at sign-in.
// The secret and the recovery codes live in this component's state only:
// never in the query cache, storage or the URL, and gone when it unmounts.
export function AuthenticatorSetup({ step, onConfirmed, onDone, onConflict }: Props) {
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [starting, setStarting] = useState(false);
  const [copied, setCopied] = useState(false);
  const form = useForm({ resolver: zodResolver(schema), defaultValues: { code: "" } });
  const { errors, isSubmitting } = form.formState;

  async function start() {
    setStarting(true);
    setError(null);
    try {
      setEnrolment(await unwrap(api.POST("/onboarding/totp/start")));
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && onConflict) return onConflict();
      setError(err);
    } finally {
      setStarting(false);
    }
  }

  async function copyKey() {
    if (!enrolment) return;
    try {
      await navigator.clipboard.writeText(enrolment.manual_key);
      setCopied(true);
    } catch {
      setCopied(false); // the key is on screen to copy by hand
    }
  }

  const onSubmit = form.handleSubmit(async ({ code }) => {
    setError(null);
    form.reset({ code: "" });
    try {
      const res = await unwrap(api.POST("/onboarding/totp/confirm", { body: { code } }));
      onConfirmed?.(res);
      setCodes(res.recovery_codes);
    } catch (err) {
      if (applyFieldErrors(err, form.setError)) return;
      if (err instanceof ApiError && err.status === 409 && onConflict) return onConflict();
      setError(err);
    }
  });

  if (codes) {
    return (
      <div className="mx-auto grid max-w-md gap-6">
        <StepHeading step={step} title="Save your recovery codes">
          If you lose your phone, each code signs you in once instead of the app. This is the only time
          they are shown.
        </StepHeading>
        <RecoveryCodes codes={codes} onDone={onDone} />
      </div>
    );
  }

  return (
    <div className="mx-auto grid max-w-md gap-6">
      <StepHeading step={step} title="Set up your authenticator">
        Use an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…). You&apos;ll enter
        its code each time you sign in.
      </StepHeading>

      {!enrolment ? (
        <Button onClick={start} disabled={starting}>
          {starting ? "Preparing…" : "Show QR code"}
        </Button>
      ) : (
        <>
          <div className="grid justify-items-center gap-3 rounded-lg border p-4">
            {/* A data: URL from our own API, allowed by the CSP's img-src. */}
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={`data:image/png;base64,${enrolment.qr_png_base64}`}
              alt="QR code to scan with your authenticator app"
              width={200}
              height={200}
              className="size-50"
            />
            <p className="text-sm text-muted-foreground">Can&apos;t scan it? Enter this key in the app:</p>
            <code className="break-all rounded bg-muted px-2 py-1 text-sm">{enrolment.manual_key}</code>
            <Button type="button" variant="outline" size="sm" onClick={copyKey}>
              {copied ? "Copied" : "Copy key"}
            </Button>
          </div>
          <form onSubmit={onSubmit} noValidate className="grid gap-4">
            <TextField
              label="6-digit code from the app"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              error={errors.code?.message}
              {...form.register("code")}
            />
            <Button type="submit" disabled={isSubmitting}>
              {isSubmitting ? "Checking…" : "Confirm"}
            </Button>
          </form>
        </>
      )}

      {error !== null && <ErrorNotice error={error} />}
    </div>
  );
}
