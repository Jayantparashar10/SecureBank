"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { OtpInput } from "@/components/bank/OtpInput";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import { formatCountdown, formatTime } from "@/lib/format";
import { useNow } from "@/lib/use-now";
import { nicknameField, PATTERNS } from "@/lib/validation/rules";

const RESEND_SPACING_MS = 60_000; // the API's 60 s between codes

// A payee that is still waiting for its code (the list's "Confirm" button).
export type PendingPayee = { id: string; nickname: string };

type Step =
  | { name: "lookup" }
  | { name: "confirm"; maskedName: string; token: string }
  | { name: "code"; payeeId: string; nickname: string; challengeId: string | null; nextSendAt: number }
  | { name: "done"; nickname: string; activeAt: string };

type Props = { open: boolean; onOpenChange: (open: boolean) => void; pending?: PendingPayee | null };

// Add payee in three steps: look up (handle or account number) → check the
// masked name and choose a nickname → the emailed code. Or, for a payee that
// is already added but not confirmed, just the code step.
export function AddPayeeDialog({ open, onOpenChange, pending }: Props) {
  const queryClient = useQueryClient();
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) void queryClient.invalidateQueries({ queryKey: ["payees"] });
        onOpenChange(next);
      }}
    >
      <DialogContent>
        {/* Mounted only while open, so each opening starts afresh. */}
        <AddPayeeFlow pending={pending} onClose={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  );
}

function AddPayeeFlow({ pending, onClose }: { pending?: PendingPayee | null; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [step, setStep] = useState<Step>(
    pending
      ? { name: "code", payeeId: pending.id, nickname: pending.nickname, challengeId: null, nextSendAt: 0 }
      : { name: "lookup" },
  );
  const changed = () => void queryClient.invalidateQueries({ queryKey: ["payees"] });

  switch (step.name) {
    case "lookup":
      return <LookupStep onFound={(maskedName, token) => setStep({ name: "confirm", maskedName, token })} />;
    case "confirm":
      return (
        <ConfirmStep
          maskedName={step.maskedName}
          token={step.token}
          onExpired={() => setStep({ name: "lookup" })}
          onAdded={(payeeId, nickname, challengeId) => {
            changed();
            setStep({ name: "code", payeeId, nickname, challengeId, nextSendAt: Date.now() + RESEND_SPACING_MS });
          }}
          onClose={onClose}
        />
      );
    case "code":
      return (
        <CodeStep
          key={step.challengeId ?? "none"}
          step={step}
          onSent={(challengeId) => setStep({ ...step, challengeId, nextSendAt: Date.now() + RESEND_SPACING_MS })}
          onWait={(seconds) => setStep({ ...step, nextSendAt: Date.now() + seconds * 1000 })}
          onVerified={(activeAt) => {
            changed();
            setStep({ name: "done", nickname: step.nickname, activeAt });
          }}
        />
      );
    case "done":
      return (
        <>
          <DialogHeader>
            <DialogTitle>Payee added</DialogTitle>
            <DialogDescription>
              {step.nickname} is confirmed. For your safety, you can send money to them from{" "}
              {formatTime(Date.parse(step.activeAt))} IST, 10 minutes from now.
            </DialogDescription>
          </DialogHeader>
          <Button onClick={onClose}>Done</Button>
        </>
      );
  }
}

// lookupLimit: the 10-lookups-an-hour limit, said plainly with the wait.
function lookupLimit(err: ApiError): string {
  const wait = err.retryAfter ? ` Try again in ${Math.ceil(err.retryAfter / 60)} min.` : " Try again later.";
  return `You've looked up the most payees allowed this hour (10).${wait}`;
}

function LookupStep({ onFound }: { onFound: (maskedName: string, token: string) => void }) {
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { handle_or_account: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit({ handle_or_account }: { handle_or_account: string }) {
    setError(null);
    try {
      const res = await unwrap(api.POST("/payees/lookup", { body: { handle_or_account: handle_or_account.trim() } }));
      onFound(res.display_name_masked, res.lookup_token);
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  const limited = error instanceof ApiError && error.status === 429;
  return (
    <>
      <DialogHeader>
        <DialogTitle>Add a payee</DialogTitle>
        <DialogDescription>Enter their SecureBank handle or 12-digit account number.</DialogDescription>
      </DialogHeader>
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <TextField
          label="Handle or account number"
          autoComplete="off"
          spellCheck={false}
          placeholder="asha0427@securebank"
          maxLength={64}
          error={errors.handle_or_account?.message}
          {...form.register("handle_or_account", {
            validate: (v) => v.trim() !== "" || "Enter a handle or an account number.",
          })}
        />
        {limited ? (
          <p role="alert" className="rounded-lg border border-destructive/30 p-3 text-sm">
            {lookupLimit(error)}
          </p>
        ) : (
          error !== null && <ErrorNotice error={error} />
        )}
        <Button type="submit" disabled={isSubmitting || limited}>
          {isSubmitting ? "Looking up…" : "Look up"}
        </Button>
      </form>
    </>
  );
}

type ConfirmProps = {
  maskedName: string;
  token: string;
  onExpired: () => void;
  onAdded: (payeeId: string, nickname: string, challengeId: string) => void;
  onClose: () => void;
};

function ConfirmStep({ maskedName, token, onExpired, onAdded, onClose }: ConfirmProps) {
  const [error, setError] = useState<unknown>(null);
  const [savedWithoutCode, setSavedWithoutCode] = useState<ApiError | null>(null);
  const form = useForm({ defaultValues: { nickname: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit({ nickname }: { nickname: string }) {
    setError(null);
    try {
      const res = await unwrap(api.POST("/payees", { body: { lookup_token: token, nickname } }));
      onAdded(res.payee_id, nickname, res.challenge_id);
    } catch (err) {
      if (applyFieldErrors(err, form.setError)) return;
      // 429: the payee was saved, but the code couldn't be sent yet (60 s between codes).
      if (err instanceof ApiError && err.status === 429) return setSavedWithoutCode(err);
      // 404: the lookup expired (10 minutes) or was used.
      if (err instanceof ApiError && err.status === 404) return onExpired();
      setError(err);
    }
  }

  if (savedWithoutCode) {
    const wait = savedWithoutCode.retryAfter ? `${savedWithoutCode.retryAfter} seconds` : "a minute";
    return (
      <>
        <DialogHeader>
          <DialogTitle>Payee saved, not confirmed yet</DialogTitle>
          <DialogDescription>
            We can only email one code a minute. In {wait}, choose Confirm next to this payee in your list to get
            its code.
          </DialogDescription>
        </DialogHeader>
        <Button onClick={onClose}>Close</Button>
      </>
    );
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>Is this who you meant?</DialogTitle>
        <DialogDescription>
          Name on the account: <span className="font-medium text-foreground">{maskedName}</span>
        </DialogDescription>
      </DialogHeader>
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <TextField
          label="Nickname"
          hint="Only you see it. Letters, digits and spaces, up to 30."
          autoComplete="off"
          maxLength={30}
          error={errors.nickname?.message}
          {...form.register("nickname", {
            validate: (v) => nicknameField.safeParse(v).success || "Use 1 to 30 letters, digits or spaces.",
          })}
        />
        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Adding…" : "Add and email me a code"}
        </Button>
      </form>
    </>
  );
}

type CodeProps = {
  step: Extract<Step, { name: "code" }>;
  onSent: (challengeId: string) => void;
  onWait: (seconds: number) => void;
  onVerified: (activeAt: string) => void;
};

function CodeStep({ step, onSent, onWait, onVerified }: CodeProps) {
  const codeId = useId();
  const now = useNow();
  const [error, setError] = useState<unknown>(null);
  const [sending, setSending] = useState(false);
  const form = useForm({ defaultValues: { otp: "" } });
  const { errors, isSubmitting } = form.formState;
  const waitMs = step.nextSendAt - now;

  async function send() {
    setError(null);
    setSending(true);
    try {
      const res = await unwrap(api.POST("/payees/{payee_id}/resend", { params: { path: { payee_id: step.payeeId } } }));
      onSent(res.challenge_id);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429 && err.retryAfter) onWait(err.retryAfter);
      setError(err);
    } finally {
      setSending(false);
    }
  }

  async function submit({ otp }: { otp: string }) {
    setError(null);
    form.reset({ otp: "" }); // the code leaves the form as soon as it is sent
    try {
      const res = await unwrap(
        api.POST("/payees/{payee_id}/verify", {
          params: { path: { payee_id: step.payeeId } },
          body: { challenge_id: step.challengeId!, otp },
        }),
      );
      onVerified(res.active_at);
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>Confirm {step.nickname}</DialogTitle>
        <DialogDescription>
          {step.challengeId
            ? "Enter the 6-digit code we emailed you. It works for 5 minutes."
            : "We'll email you a code to confirm this payee."}
        </DialogDescription>
      </DialogHeader>
      {step.challengeId && (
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
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? "Checking…" : "Confirm payee"}
          </Button>
        </form>
      )}
      {error !== null && <ErrorNotice error={error} />}
      <Button
        variant={step.challengeId ? "outline" : "default"}
        onClick={() => void send()}
        disabled={sending || waitMs > 0}
      >
        {step.challengeId ? "Send a new code" : "Send a code"}
        {waitMs > 0 && ` (${formatCountdown(waitMs)})`}
      </Button>
    </>
  );
}
