"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";

import { AuthenticatorSetup } from "@/components/bank/AuthenticatorSetup";
import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { OtpInput } from "@/components/bank/OtpInput";
import { StepHeading } from "@/components/bank/StepHeading";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { finishSignIn, pendingSignIn, setPendingSignIn } from "@/lib/session/sign-in";
import { PATTERNS } from "@/lib/validation/rules";

type SecondFactor = components["schemas"]["SecondFactorResponse"];

// 401: the 5-minute window passed or the sign-in was ended; 423: locked (that
// sign-in ended too). Either way the user starts again from /login.
const ended = (err: unknown) => err instanceof ApiError && (err.status === 401 || err.status === 423);

function StartAgain({ children = "Start again" }: { children?: React.ReactNode }) {
  return (
    <Link href="/login" prefetch={false} className="text-sm underline underline-offset-4">
      {children}
    </Link>
  );
}

// /login/verify: the second sign-in step. The session is pre-2FA here, so the
// page relies on the sign-in started on /login in this tab; without one it
// goes back there.
export default function VerifyPage() {
  const router = useRouter();
  const [pending] = useState(pendingSignIn);

  useEffect(() => {
    if (!pending) router.replace("/login");
  }, [pending, router]);

  if (!pending) {
    return (
      <p role="status" className="p-6 text-sm text-muted-foreground">
        Loading…
      </p>
    );
  }
  return (
    <main className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center gap-6 px-4 py-10">
      {pending.next === "totp" ? <SecondFactorStep /> : <Reenrolment challengeId={pending.challengeId} />}
    </main>
  );
}

function SecondFactorStep() {
  const router = useRouter();
  const codeId = useId();
  const [recovery, setRecovery] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { code: "", recovery_code: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit({ code, recovery_code }: { code: string; recovery_code: string }) {
    setError(null);
    form.reset({ code: "", recovery_code: "" }); // the code leaves the form as soon as it is sent
    try {
      const body = recovery ? { recovery_code } : { code };
      const res: SecondFactor = await unwrap(api.POST("/auth/login/totp", { body }));
      await finishSignIn(router, res);
    } catch (err) {
      if (ended(err)) setPendingSignIn(null);
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  function switchMode() {
    setRecovery((r) => !r);
    setError(null);
    form.reset({ code: "", recovery_code: "" });
  }

  return (
    <>
      <StepHeading title="Two-step verification">
        {recovery
          ? "Enter one of the recovery codes you saved when you set up your authenticator. Each works once."
          : "Enter the 6-digit code from your authenticator app."}
      </StepHeading>
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        {recovery ? (
          <TextField
            label="Recovery code"
            autoComplete="off"
            spellCheck={false}
            maxLength={32}
            placeholder="xxxxx-xxxxx"
            error={errors.recovery_code?.message}
            {...form.register("recovery_code", { validate: (v) => !recovery || v.trim() !== "" || "Enter a recovery code." })}
          />
        ) : (
          <div className="grid gap-1.5">
            <Label htmlFor={codeId}>Authenticator code</Label>
            <Controller
              control={form.control}
              name="code"
              rules={{ validate: (v) => recovery || PATTERNS.otp.test(v) || "Enter the 6-digit code." }}
              render={({ field }) => (
                <OtpInput
                  id={codeId}
                  value={field.value}
                  onChange={field.onChange}
                  invalid={!!errors.code}
                  describedBy={errors.code ? `${codeId}-error` : undefined}
                />
              )}
            />
            {errors.code && (
              <p id={`${codeId}-error`} role="alert" className="text-sm text-destructive">
                {errors.code.message}
              </p>
            )}
          </div>
        )}
        {error !== null && <ErrorNotice error={error} />}
        {ended(error) ? (
          <StartAgain>Sign in again</StartAgain>
        ) : (
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? "Checking…" : "Verify"}
          </Button>
        )}
      </form>
      <div className="flex flex-wrap gap-x-4 gap-y-2">
        <button type="button" onClick={switchMode} className="text-sm underline underline-offset-4">
          {recovery ? "Use the authenticator app" : "Use a recovery code"}
        </button>
        <StartAgain />
      </div>
    </>
  );
}

// Staff reset the authenticator, so the sign-in first checks a code emailed
// to the user, then sets up the app again; that confirm completes the sign-in.
function Reenrolment({ challengeId }: { challengeId: string }) {
  const router = useRouter();
  const codeId = useId();
  const [verified, setVerified] = useState(false);
  const [signIn, setSignIn] = useState<SecondFactor | undefined>();
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { otp: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit({ otp }: { otp: string }) {
    setError(null);
    form.reset({ otp: "" });
    try {
      await unwrap(api.POST("/auth/login/verify-email", { body: { challenge_id: challengeId, otp } }));
      setVerified(true);
    } catch (err) {
      if (ended(err)) setPendingSignIn(null);
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  if (verified) {
    return (
      <AuthenticatorSetup
        onConfirmed={(res) => setSignIn(res.sign_in)}
        onDone={() => void finishSignIn(router, signIn)}
      />
    );
  }

  return (
    <>
      <StepHeading title="Set up your authenticator again">
        Your authenticator was reset by our staff. To check it&apos;s you, enter the 6-digit code we just emailed
        you; then you&apos;ll set up the app again.
      </StepHeading>
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <div className="grid gap-1.5">
          <Label htmlFor={codeId}>Code from the email</Label>
          <Controller
            control={form.control}
            name="otp"
            rules={{ validate: (v) => PATTERNS.otp.test(v) || "Enter the 6-digit code." }}
            render={({ field }) => (
              <OtpInput
                id={codeId}
                value={field.value}
                onChange={field.onChange}
                invalid={!!errors.otp}
                describedBy={errors.otp ? `${codeId}-error` : undefined}
              />
            )}
          />
          {errors.otp && (
            <p id={`${codeId}-error`} role="alert" className="text-sm text-destructive">
              {errors.otp.message}
            </p>
          )}
        </div>
        {error !== null && <ErrorNotice error={error} />}
        {ended(error) ? (
          <StartAgain>Sign in again</StartAgain>
        ) : (
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? "Checking…" : "Continue"}
          </Button>
        )}
      </form>
      <p className="text-sm text-muted-foreground">
        No code? <StartAgain>Sign in again</StartAgain> to get a new one (after a minute).
      </p>
    </>
  );
}
