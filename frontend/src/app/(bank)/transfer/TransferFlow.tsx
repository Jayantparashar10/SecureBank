"use client";

import { useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useEffect, useId, useRef, useState } from "react";
import { Controller, useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { OtpInput } from "@/components/bank/OtpInput";
import { PayeeSelect } from "@/components/bank/PayeeSelect";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { useAccounts, useLimits } from "@/lib/accounts/queries";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { formatCountdown, formatTime } from "@/lib/format";
import { compareAmounts, formatAmount } from "@/lib/money";
import { useNow } from "@/lib/use-now";
import { amountField, PATTERNS, textField } from "@/lib/validation/rules";

type Draft = components["schemas"]["TransferDraft"];
type Transfer = components["schemas"]["Transfer"];
type Result = components["schemas"]["TransferResult"];
type Details = { from_account_id: string; payee_id: string; amount: string; remark: string };

const RESEND_SPACING_MS = 60_000; // the API's 60 s between codes

// The flow mirrors the backend's states: details → (draft: awaiting_pin)
// review → PIN → (awaiting_otp) code → completed | held; or it ends
// (cancelled, expired, failed, PIN locked) with what to do next.
type Step =
  | { name: "details" }
  | { name: "review"; draft: Draft }
  | { name: "pin"; draft: Draft }
  | { name: "otp"; draft: Draft; challengeId: string; otpExpiresAt: number; nextSendAt: number }
  | { name: "result"; draft: Draft; result: Result }
  | { name: "ended"; draft: Draft; status: Transfer["status"]; message?: string; pinLocked?: boolean };

const IN_PROGRESS = new Set<Transfer["status"]>(["awaiting_pin", "awaiting_otp"]);

// The API's message for one field, if a 422 named it. Other fields' errors
// (e.g. "amount" when the balance no longer covers it at confirm) aren't the
// step's to show: the transfer has failed.
const fieldError = (err: unknown, name: string) =>
  err instanceof ApiError && err.status === 422 ? err.fields[name] : undefined;

export function TransferFlow() {
  const queryClient = useQueryClient();
  const [step, setStep] = useState<Step>({ name: "details" });
  // Kept between attempts so the form survives a cancel or an error.
  const [details, setDetails] = useState<Details>({ from_account_id: "", payee_id: "", amount: "", remark: "" });

  // Balances, limits and notifications change once a transfer is decided.
  const decided = () => {
    for (const key of [["accounts"], ["limits"], ["notifications"]]) void queryClient.invalidateQueries({ queryKey: key });
  };

  // After an error that isn't about a field: read the transfer again. If it
  // is still waiting, stay on the step with the error; otherwise end the
  // flow with its real state.
  async function recheck(draft: Draft, err: unknown, stay: (error: unknown) => void) {
    try {
      const t = await unwrap(api.GET("/transfers/{transfer_id}", { params: { path: { transfer_id: draft.transfer_id } } }));
      if (IN_PROGRESS.has(t.status)) return stay(err);
      if (t.status !== "cancelled") decided();
      setStep({ name: "ended", draft, status: t.status, message: err instanceof ApiError ? err.message : undefined });
    } catch {
      stay(err);
    }
  }

  async function cancel(draft: Draft, stay: (error: unknown) => void) {
    try {
      await unwrap(api.POST("/transfers/{transfer_id}/cancel", { params: { path: { transfer_id: draft.transfer_id } } }));
      setStep({ name: "ended", draft, status: "cancelled" });
    } catch (err) {
      await recheck(draft, err, stay);
    }
  }

  switch (step.name) {
    case "details":
      return (
        <DetailsStep
          initial={details}
          onCreated={(draft, sent) => {
            setDetails(sent);
            setStep({ name: "review", draft });
          }}
        />
      );
    case "review":
      return (
        <ReviewStep
          draft={step.draft}
          onContinue={() => setStep({ name: "pin", draft: step.draft })}
          onCancel={(stay) => cancel(step.draft, stay)}
        />
      );
    case "pin":
      return (
        <PinStep
          draft={step.draft}
          onAccepted={(challengeId, otpExpiresAt) =>
            setStep({
              name: "otp",
              draft: step.draft,
              challengeId,
              otpExpiresAt: Date.parse(otpExpiresAt),
              nextSendAt: Date.now() + RESEND_SPACING_MS,
            })
          }
          onLocked={(message) => setStep({ name: "ended", draft: step.draft, status: "cancelled", message, pinLocked: true })}
          onError={(err, stay) => recheck(step.draft, err, stay)}
          onCancel={(stay) => cancel(step.draft, stay)}
        />
      );
    case "otp":
      return (
        <OtpStep
          step={step}
          onResent={(challengeId, otpExpiresAt) =>
            setStep({ ...step, challengeId, otpExpiresAt: Date.parse(otpExpiresAt), nextSendAt: Date.now() + RESEND_SPACING_MS })
          }
          onWait={(seconds) => setStep({ ...step, nextSendAt: Date.now() + seconds * 1000 })}
          onDone={(result) => {
            decided();
            setStep({ name: "result", draft: step.draft, result });
          }}
          onError={(err, stay) => recheck(step.draft, err, stay)}
          onCancel={(stay) => cancel(step.draft, stay)}
        />
      );
    case "result":
      return (
        <ResultStep
          draft={step.draft}
          result={step.result}
          onAgain={() => {
            setDetails({ from_account_id: "", payee_id: "", amount: "", remark: "" }); // a sent transfer isn't a template
            setStep({ name: "details" });
          }}
        />
      );
    case "ended":
      return <EndedStep step={step} onAgain={() => setStep({ name: "details" })} />;
  }
}

// Each step's heading takes focus when the step appears, so keyboard and
// screen-reader users start at the new step instead of the top of the page.
function useFocusOnMount<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  useEffect(() => ref.current?.focus(), []);
  return ref;
}

function Heading({ title, children }: { title: string; children?: React.ReactNode }) {
  const ref = useFocusOnMount<HTMLHeadingElement>();
  return (
    <div className="grid gap-1">
      <h1 ref={ref} tabIndex={-1} className="text-2xl font-semibold outline-none">{title}</h1>
      {children && <p className="text-sm text-muted-foreground">{children}</p>}
    </div>
  );
}

// ---- Details ----

function DetailsStep({ initial, onCreated }: { initial: Details; onCreated: (draft: Draft, sent: Details) => void }) {
  const accounts = useAccounts();
  const limits = useLimits();
  const payeeId = useId();
  const [error, setError] = useState<unknown>(null);
  // One Idempotency-Key per draft: a retry or a double click with the same
  // details sends the same key (the API returns the same transfer); changed
  // details are a new draft with a new key.
  const sentWith = useRef<{ key: string; body: string } | null>(null);
  const form = useForm<Details>({ defaultValues: initial });
  const { errors, isSubmitting } = form.formState;
  const perTransfer = limits.data?.per_transfer;
  const usable = (accounts.data ?? []).filter((a) => a.status === "active");
  const firstUsable = usable[0]?.id;
  useEffect(() => {
    if (firstUsable && !form.getValues("from_account_id")) form.setValue("from_account_id", firstUsable);
  }, [firstUsable, form]);

  async function submit(values: Details) {
    setError(null);
    const body = { ...values, remark: values.remark.trim() };
    const text = JSON.stringify(body);
    if (sentWith.current?.body !== text) sentWith.current = { key: crypto.randomUUID(), body: text };
    try {
      const draft = await unwrap(
        api.POST("/transfers", { params: { header: { "Idempotency-Key": sentWith.current.key } }, body }),
      );
      onCreated(draft, values);
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <Heading title="Send money">You&apos;ll review the transfer, then confirm it with your PIN and an emailed code.</Heading>
      {accounts.isError && <ErrorNotice error={accounts.error} onRetry={() => void accounts.refetch()} />}
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <div className="grid gap-1.5">
          <Label htmlFor="from_account_id">From</Label>
          <select
            id="from_account_id"
            aria-invalid={errors.from_account_id ? true : undefined}
            className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm aria-invalid:border-destructive"
            {...form.register("from_account_id", { required: "Choose the account to pay from." })}
          >
            {usable.length === 0 && <option value="">{accounts.isPending ? "Loading accounts…" : "No active account"}</option>}
            {usable.map((a) => (
              <option key={a.id} value={a.id}>
                {a.type === "savings" ? "Savings" : a.type} {a.masked_number} · {formatAmount(a.balance)}
              </option>
            ))}
          </select>
          {errors.from_account_id && <p role="alert" className="text-sm text-destructive">{errors.from_account_id.message}</p>}
        </div>

        <div className="grid gap-1.5">
          <Label htmlFor={payeeId}>To</Label>
          <Controller
            control={form.control}
            name="payee_id"
            rules={{ required: "Choose a payee." }}
            render={({ field }) => (
              <PayeeSelect
                id={payeeId}
                value={field.value}
                onChange={field.onChange}
                invalid={!!errors.payee_id}
                describedBy={errors.payee_id ? `${payeeId}-error` : `${payeeId}-hint`}
              />
            )}
          />
          {errors.payee_id ? (
            <p id={`${payeeId}-error`} role="alert" className="text-sm text-destructive">
              {errors.payee_id.message}
            </p>
          ) : (
            <p id={`${payeeId}-hint`} className="text-xs text-muted-foreground">
              New payees can be paid 10 minutes after you confirm them.{" "}
              <Link href="/payees" prefetch={false} className="underline underline-offset-4">
                Manage payees
              </Link>
            </p>
          )}
        </div>

        <TextField
          label="Amount (₹)"
          inputMode="decimal"
          autoComplete="off"
          placeholder="1500.00"
          hint={perTransfer ? `Up to ${formatAmount(perTransfer)} per transfer.` : undefined}
          error={errors.amount?.message}
          {...form.register("amount", {
            setValueAs: (v: string) => v.trim(),
            validate: (v) => {
              if (!amountField.safeParse(v).success) return "Enter an amount like 1500 or 1500.50.";
              if (compareAmounts(v, "0") === 0) return "Enter an amount above zero.";
              if (perTransfer && compareAmounts(v, perTransfer) > 0) return `The most you can send at once is ${formatAmount(perTransfer)}.`;
              return true;
            },
          })}
        />

        <TextField
          label="Remark (optional)"
          autoComplete="off"
          maxLength={100}
          hint="Up to 100 characters. The payee sees it on their statement."
          error={errors.remark?.message}
          {...form.register("remark", {
            validate: (v) =>
              [...v].length > 100 ? "Use at most 100 characters." : textField.safeParse(v).success || "Remove special control characters.",
          })}
        />

        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Checking…" : "Continue"}
        </Button>
      </form>
    </div>
  );
}

// ---- Review: the server's summary, not the form's values ----

function Summary({ draft }: { draft: Draft }) {
  const s = draft.summary;
  return (
    <dl className="grid gap-3 rounded-lg border p-4 text-sm">
      <Row label="Amount">
        <span className="text-xl font-semibold tabular-nums" data-testid="amount">
          {formatAmount(s.amount)}
        </span>
      </Row>
      <Row label="From">
        <span className="font-mono">{s.from_masked}</span>
      </Row>
      <Row label="To">{s.payee_masked}</Row>
      <Row label="Reference">
        <span className="font-mono">{draft.reference}</span>
      </Row>
    </dl>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

type CancelFn = (stay: (error: unknown) => void) => Promise<void>;

function CancelButton({ onCancel, onError, disabled }: { onCancel: CancelFn; onError: (e: unknown) => void; disabled?: boolean }) {
  const [busy, setBusy] = useState(false);
  return (
    <Button
      variant="outline"
      disabled={busy || disabled}
      onClick={async () => {
        setBusy(true);
        await onCancel(onError);
        setBusy(false);
      }}
    >
      {busy ? "Cancelling…" : "Cancel transfer"}
    </Button>
  );
}

function ReviewStep({ draft, onContinue, onCancel }: { draft: Draft; onContinue: () => void; onCancel: CancelFn }) {
  const [error, setError] = useState<unknown>(null);
  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <Heading title="Check the transfer">
        Nothing has moved yet. If you don&apos;t finish by {formatTime(Date.parse(draft.expires_at))} IST, it expires.
      </Heading>
      <Summary draft={draft} />
      {error !== null && <ErrorNotice error={error} />}
      <div className="grid gap-2">
        <Button onClick={onContinue}>Continue to PIN</Button>
        <CancelButton onCancel={onCancel} onError={setError} />
      </div>
    </div>
  );
}

// ---- PIN ----

type PinProps = {
  draft: Draft;
  onAccepted: (challengeId: string, otpExpiresAt: string) => void;
  onLocked: (message: string) => void;
  onError: (err: unknown, stay: (error: unknown) => void) => Promise<void>;
  onCancel: CancelFn;
};

function PinStep({ draft, onAccepted, onLocked, onError, onCancel }: PinProps) {
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { pin: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit({ pin }: { pin: string }) {
    setError(null);
    form.reset({ pin: "" }); // the PIN leaves the form as soon as it is sent
    try {
      const res = await unwrap(
        api.POST("/transfers/{transfer_id}/pin", { params: { path: { transfer_id: draft.transfer_id } }, body: { pin } }),
      );
      onAccepted(res.challenge_id, res.otp_expires_at);
    } catch (err) {
      const wrong = fieldError(err, "pin"); // wrong PIN: the message names the attempts left
      if (wrong) return form.setError("pin", { type: "server", message: wrong });
      if (err instanceof ApiError && err.status === 423) return onLocked(err.message);
      await onError(err, setError);
    }
  }

  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <Heading title="Enter your Transaction PIN" />
      <Summary draft={draft} />
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <TextField
          label="Transaction PIN"
          type="password"
          inputMode="numeric"
          autoComplete="off"
          maxLength={6}
          error={errors.pin?.message}
          {...form.register("pin", { validate: (v) => PATTERNS.pin.test(v) || "Your PIN is 6 digits." })}
        />
        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Checking…" : "Continue"}
        </Button>
      </form>
      <CancelButton onCancel={onCancel} onError={setError} disabled={isSubmitting} />
    </div>
  );
}

// ---- Emailed code ----

type OtpProps = {
  step: Extract<Step, { name: "otp" }>;
  onResent: (challengeId: string, otpExpiresAt: string) => void;
  onWait: (seconds: number) => void;
  onDone: (result: Result) => void;
  onError: (err: unknown, stay: (error: unknown) => void) => Promise<void>;
  onCancel: CancelFn;
};

function OtpStep({ step, onResent, onWait, onDone, onError, onCancel }: OtpProps) {
  const codeId = useId();
  const now = useNow();
  const [error, setError] = useState<unknown>(null);
  const [sending, setSending] = useState(false);
  const form = useForm({ defaultValues: { otp: "" } });
  const { errors, isSubmitting } = form.formState;
  const id = step.draft.transfer_id;
  const expiresIn = step.otpExpiresAt - now;
  const waitMs = step.nextSendAt - now;

  async function submit({ otp }: { otp: string }) {
    setError(null);
    form.reset({ otp: "" }); // the code leaves the form as soon as it is sent
    try {
      const res = await unwrap(
        api.POST("/transfers/{transfer_id}/confirm", {
          params: { path: { transfer_id: id } },
          body: { challenge_id: step.challengeId, otp },
        }),
      );
      onDone(res);
    } catch (err) {
      const wrong = fieldError(err, "otp");
      if (wrong) return form.setError("otp", { type: "server", message: wrong });
      if (err instanceof ApiError && err.status === 423) return setError(err); // too many wrong codes: send a new one
      await onError(err, setError); // e.g. the balance no longer covers it: the transfer failed
    }
  }

  async function resend() {
    setError(null);
    setSending(true);
    try {
      const res = await unwrap(api.POST("/transfers/{transfer_id}/otp/resend", { params: { path: { transfer_id: id } } }));
      form.reset({ otp: "" });
      onResent(res.challenge_id, res.otp_expires_at);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        if (err.retryAfter) onWait(err.retryAfter);
        setError(err);
      } else {
        await onError(err, setError);
      }
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <Heading title="Enter the emailed code">We emailed you a 6-digit code for this transfer.</Heading>
      <Summary draft={step.draft} />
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
                describedBy={errors.otp ? `${codeId}-error` : `${codeId}-expiry`}
              />
            )}
          />
          {errors.otp && (
            <p id={`${codeId}-error`} role="alert" className="text-sm text-destructive">
              {errors.otp.message}
            </p>
          )}
          <p id={`${codeId}-expiry`} className="text-xs text-muted-foreground">
            {expiresIn > 0 ? `The code expires in ${formatCountdown(expiresIn)}.` : "The code has expired. Send a new one."}
          </p>
        </div>
        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Sending money…" : "Confirm transfer"}
        </Button>
      </form>
      <div className="grid gap-2">
        <Button variant="outline" onClick={() => void resend()} disabled={sending || waitMs > 0 || isSubmitting}>
          Send a new code{waitMs > 0 && ` (${formatCountdown(waitMs)})`}
        </Button>
        <CancelButton onCancel={onCancel} onError={setError} disabled={isSubmitting} />
      </div>
    </div>
  );
}

// ---- Outcomes ----

function ResultStep({ draft, result, onAgain }: { draft: Draft; result: Result; onAgain: () => void }) {
  const held = result.status === "held";
  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <Heading title={held ? "Transfer under review" : "Money sent"}>
        {held
          ? "For your safety, our team checks some larger or unusual transfers before they go. No money has moved yet; we'll email you when it's decided."
          : `${formatAmount(draft.summary.amount)} is on its way to ${draft.summary.payee_masked}.`}
      </Heading>
      <dl className="grid gap-3 rounded-lg border p-4 text-sm">
        <Row label="Reference">
          <span className="font-mono" data-testid="reference">
            {result.reference}
          </span>
        </Row>
        <Row label="Amount">{formatAmount(draft.summary.amount)}</Row>
        <Row label="To">{draft.summary.payee_masked}</Row>
        <Row label={held ? "Balance (unchanged)" : "New balance"}>
          <span className="tabular-nums" data-testid="new-balance">
            {formatAmount(result.new_balance)}
          </span>
        </Row>
      </dl>
      <Actions transferId={draft.transfer_id} onAgain={onAgain} />
    </div>
  );
}

const ENDED: Partial<Record<Transfer["status"], string>> = {
  cancelled: "Transfer cancelled",
  expired: "Transfer expired",
  failed: "Transfer failed",
  rejected: "Transfer not sent",
  completed: "Transfer already sent",
  held: "Transfer under review",
};

function EndedStep({ step, onAgain }: { step: Extract<Step, { name: "ended" }>; onAgain: () => void }) {
  const moved = step.status === "completed";
  const heading = useFocusOnMount<HTMLHeadingElement>();
  return (
    <div className="mx-auto grid w-full max-w-md gap-6">
      <div role="alert" className="grid gap-2">
        <h1 ref={heading} tabIndex={-1} className="text-2xl font-semibold outline-none">{step.pinLocked ? "Your PIN is locked" : (ENDED[step.status] ?? "Transfer stopped")}</h1>
        {step.message && !step.pinLocked && <p className="text-sm">{step.message}</p>}
        {step.pinLocked ? (
          <p className="text-sm text-muted-foreground">
            No money moved. To send money again,{" "}
            <Link href="/settings/security#pin" prefetch={false} className="underline underline-offset-4">
              reset your Transaction PIN in Settings
            </Link>{" "}
            with your authenticator and a code we email you, then start a new transfer.
          </p>
        ) : (
          !moved && step.status !== "held" && <p className="text-sm text-muted-foreground">No money moved.</p>
        )}
      </div>
      <Actions transferId={step.draft.transfer_id} onAgain={onAgain} />
    </div>
  );
}

function Actions({ transferId, onAgain }: { transferId: string; onAgain: () => void }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-2 text-sm">
      <Link href={`/transfer/${transferId}`} prefetch={false} className="underline underline-offset-4">
        View transfer details
      </Link>
      <button type="button" onClick={onAgain} className="underline underline-offset-4">
        Send another transfer
      </button>
      <Link href="/dashboard" prefetch={false} className="underline underline-offset-4">
        Back to dashboard
      </Link>
    </div>
  );
}
