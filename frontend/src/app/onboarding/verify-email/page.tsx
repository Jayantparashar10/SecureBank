"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StepHeading } from "@/components/bank/StepHeading";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import { formatCountdown } from "@/lib/format";
import { sentChallenge, type SentChallenge } from "@/lib/onboarding/challenge";
import { refreshSession } from "@/lib/session/session";
import { useNow } from "@/lib/use-now";
import { otpField } from "@/lib/validation/rules";

const RESEND_SPACING_MS = 60_000; // the API allows one code a minute
const schema = z.object({ otp: otpField });

export default function VerifyEmailPage() {
  const [challenge, setChallenge] = useState<SentChallenge | null>(sentChallenge);
  const [resendAt, setResendAt] = useState(() => (challenge ? challenge.sentAt + RESEND_SPACING_MS : 0));
  const [customerId, setCustomerId] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [sending, setSending] = useState(false);
  const now = useNow();
  const form = useForm({ resolver: zodResolver(schema), defaultValues: { otp: "" } });
  const { errors, isSubmitting } = form.formState;

  const onSubmit = form.handleSubmit(async ({ otp }) => {
    if (!challenge) return;
    setError(null);
    form.reset({ otp: "" }); // the code leaves the form as soon as it is sent
    try {
      const res = await unwrap(api.POST("/onboarding/email/verify", { body: { challenge_id: challenge.id, otp } }));
      setCustomerId(res.customer_id);
    } catch (err) {
      if (applyFieldErrors(err, form.setError)) return;
      if (err instanceof ApiError && err.status === 409) return void refreshSession(); // verified elsewhere
      if (err instanceof ApiError && err.status === 423) setChallenge(null); // that code is used up
      setError(err);
    }
  });

  async function resend() {
    setSending(true);
    setError(null);
    try {
      const { challenge_id } = await unwrap(api.POST("/onboarding/email/resend"));
      setChallenge({ id: challenge_id, sentAt: Date.now() });
      setResendAt(Date.now() + RESEND_SPACING_MS);
      form.reset({ otp: "" });
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) return void refreshSession();
      if (err instanceof ApiError && err.retryAfter) setResendAt(Date.now() + err.retryAfter * 1000);
      setError(err);
    } finally {
      setSending(false);
    }
  }

  if (customerId) {
    return (
      <div className="mx-auto grid max-w-md gap-6">
        <StepHeading step={1} title="Email verified" />
        <div className="grid gap-2 rounded-lg border p-4">
          <p className="text-sm">Your customer ID is</p>
          <p className="font-mono text-3xl font-semibold tracking-wider">{customerId}</p>
          <p className="text-sm text-muted-foreground">
            You&apos;ll sign in with it. We&apos;ve also put it in the email we sent you.
          </p>
        </div>
        <Button onClick={() => void refreshSession()}>Continue</Button>
      </div>
    );
  }

  const wait = resendAt - now;
  return (
    <div className="mx-auto grid max-w-md gap-6">
      <StepHeading step={1} title="Verify your email">
        {challenge
          ? "We emailed you a 6-digit code. It expires in 5 minutes."
          : "Send yourself a code to verify your email address."}
      </StepHeading>

      {challenge && (
        <form onSubmit={onSubmit} noValidate className="grid gap-4">
          <TextField
            label="Code from the email"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            error={errors.otp?.message}
            {...form.register("otp")}
          />
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? "Checking…" : "Verify"}
          </Button>
        </form>
      )}

      {error !== null && <ErrorNotice error={error} />}

      <div className="flex items-center gap-3 text-sm">
        <Button type="button" variant={challenge ? "outline" : "default"} onClick={resend} disabled={sending || wait > 0}>
          {challenge ? "Send a new code" : "Send a code"}
        </Button>
        {wait > 0 && <span className="text-muted-foreground">Available in {formatCountdown(wait)}</span>}
      </div>
    </div>
  );
}
