"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { RecoveryCodes } from "@/components/bank/RecoveryCodes";
import { TextField } from "@/components/bank/TextField";
import { AuthenticatorCodeField, codeRule, Done, EmailCodeField, Section } from "@/components/settings/fields";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import { endSession } from "@/lib/session/end-session";
import { useProfile } from "@/lib/settings/queries";
import { emailField, PATTERNS } from "@/lib/validation/rules";

// The settings forms. Each change needs a fresh authenticator code (5 wrong
// ones end the session); password and PIN also need a code emailed on
// request. Codes, PINs and passwords go straight from the form to the API
// and are cleared from the form after each attempt.

const chars = (s: string) => [...s].length;
const needCode = "Send a code to your email first.";

// ---- Password ----

type PasswordForm = { current_password: string; new_password: string; confirm: string; totp_code: string; otp: string };
const emptyPassword: PasswordForm = { current_password: "", new_password: "", confirm: "", totp_code: "", otp: "" };

export function ChangePassword() {
  const profile = useProfile();
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const form = useForm<PasswordForm>({ defaultValues: emptyPassword });
  const { errors, isSubmitting } = form.formState;

  async function submit(v: PasswordForm) {
    setError(null);
    setDone(false);
    if (!challengeId) return form.setError("otp", { message: needCode });
    const body = { current_password: v.current_password, new_password: v.new_password, totp_code: v.totp_code, challenge_id: challengeId, otp: v.otp };
    form.resetField("totp_code");
    form.resetField("otp");
    try {
      await unwrap(api.POST("/me/password", { body }));
      form.reset(emptyPassword);
      setChallengeId(null);
      setDone(true);
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <Section id="password" title="Change password" description="Your other signed-in sessions end when you change it.">
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <TextField label="Current password" type="password" autoComplete="current-password" error={errors.current_password?.message}
          {...form.register("current_password", { required: "Enter your current password." })} />
        <TextField label="New password" type="password" autoComplete="new-password" hint="10 to 128 characters, not a password known from a data breach."
          error={errors.new_password?.message}
          {...form.register("new_password", {
            validate: (p) => (chars(p) < 10 ? "Use at least 10 characters." : chars(p) > 128 ? "Use at most 128 characters." : true),
          })} />
        <TextField label="Confirm new password" type="password" autoComplete="new-password" error={errors.confirm?.message}
          {...form.register("confirm", { validate: (c, all) => c === all.new_password || "The two passwords don't match." })} />
        <AuthenticatorCodeField error={errors.totp_code?.message} {...form.register("totp_code", codeRule)} />
        <EmailCodeField purpose="change_password" emailMasked={profile.data?.email_masked} sent={!!challengeId} onChallenge={setChallengeId}
          error={errors.otp?.message} {...form.register("otp", codeRule)} />
        {error !== null && <ErrorNotice error={error} />}
        {done && <Done>Password changed. Any other signed-in sessions were ended.</Done>}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Changing…" : "Change password"}
        </Button>
      </form>
    </Section>
  );
}

// ---- PIN ----

type PinForm = { new_pin: string; confirm_pin: string; totp_code: string; otp: string };
const emptyPin: PinForm = { new_pin: "", confirm_pin: "", totp_code: "", otp: "" };

export function ChangePin() {
  const profile = useProfile();
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const form = useForm<PinForm>({ defaultValues: emptyPin });
  const { errors, isSubmitting } = form.formState;
  const pinInput = { type: "password", inputMode: "numeric", autoComplete: "off", maxLength: 6 } as const;

  async function submit(v: PinForm) {
    setError(null);
    setDone(false);
    if (!challengeId) return form.setError("otp", { message: needCode });
    const body = { new_pin: v.new_pin, totp_code: v.totp_code, challenge_id: challengeId, otp: v.otp };
    form.reset(emptyPin); // the PIN and the codes leave the form as soon as they are sent
    try {
      await unwrap(api.POST("/me/pin", { body }));
      setChallengeId(null);
      setDone(true);
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <Section id="pin" title="Change Transaction PIN" description="Also unlocks your PIN if it was locked after 3 wrong tries.">
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <TextField label="New PIN" {...pinInput} hint="6 digits. Avoid repeated digits, runs and your mobile number's last 6 digits."
          error={errors.new_pin?.message} {...form.register("new_pin", { validate: (p) => PATTERNS.pin.test(p) || "Your PIN is 6 digits." })} />
        <TextField label="Confirm new PIN" {...pinInput} error={errors.confirm_pin?.message}
          {...form.register("confirm_pin", { validate: (c, all) => c === all.new_pin || "The two PINs don't match." })} />
        <AuthenticatorCodeField error={errors.totp_code?.message} {...form.register("totp_code", codeRule)} />
        <EmailCodeField purpose="change_pin" emailMasked={profile.data?.email_masked} sent={!!challengeId} onChallenge={setChallengeId}
          error={errors.otp?.message} {...form.register("otp", codeRule)} />
        {error !== null && <ErrorNotice error={error} />}
        {done && <Done>PIN changed. Use the new PIN for your next transfer.</Done>}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Changing…" : "Change PIN"}
        </Button>
      </form>
    </Section>
  );
}

// ---- Email ----

type Challenges = { old_challenge_id: string; new_challenge_id: string; newEmail: string };

export function ChangeEmail() {
  const queryClient = useQueryClient();
  const profile = useProfile();
  const [challenges, setChallenges] = useState<Challenges | null>(null);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const start = useForm({ defaultValues: { new_email: "", totp_code: "" } });
  const confirm = useForm({ defaultValues: { old_otp: "", new_otp: "" } });

  async function submitStart({ new_email, totp_code }: { new_email: string; totp_code: string }) {
    setError(null);
    setDone(false);
    start.resetField("totp_code");
    try {
      const res = await unwrap(api.POST("/me/email/start", { body: { new_email: new_email.trim(), totp_code } }));
      setChallenges({ ...res, newEmail: new_email.trim() });
    } catch (err) {
      if (!applyFieldErrors(err, start.setError)) setError(err);
    }
  }

  async function submitConfirm({ old_otp, new_otp }: { old_otp: string; new_otp: string }) {
    if (!challenges) return;
    setError(null);
    confirm.reset({ old_otp: "", new_otp: "" });
    try {
      await unwrap(
        api.POST("/me/email/confirm", {
          body: { old_challenge_id: challenges.old_challenge_id, old_otp, new_challenge_id: challenges.new_challenge_id, new_otp },
        }),
      );
      setChallenges(null);
      start.reset({ new_email: "", totp_code: "" });
      setDone(true);
      await queryClient.invalidateQueries({ queryKey: ["profile"] });
    } catch (err) {
      if (applyFieldErrors(err, confirm.setError)) return;
      if (err instanceof ApiError && err.status === 409) setChallenges(null); // taken, or the change was lost: start again
      setError(err);
    }
  }

  return (
    <Section id="email" title="Change email" description={profile.data && <>Codes and alerts now go to {profile.data.email_masked}.</>}>
      {!challenges ? (
        <form onSubmit={(e) => void start.handleSubmit(submitStart)(e)} noValidate className="grid gap-4">
          <TextField label="New email address" type="email" autoComplete="email" error={start.formState.errors.new_email?.message}
            {...start.register("new_email", { validate: (v) => emailField.safeParse(v.trim()).success || "Enter a valid email address." })} />
          <AuthenticatorCodeField error={start.formState.errors.totp_code?.message} {...start.register("totp_code", codeRule)} />
          {error !== null && <ErrorNotice error={error} />}
          {done && <Done>Email address changed.</Done>}
          <Button type="submit" disabled={start.formState.isSubmitting}>
            {start.formState.isSubmitting ? "Sending codes…" : "Email me the codes"}
          </Button>
        </form>
      ) : (
        <form onSubmit={(e) => void confirm.handleSubmit(submitConfirm)(e)} noValidate className="grid gap-4">
          <p className="text-sm">We sent one code to your current address and one to {challenges.newEmail}.</p>
          <TextField label="Code sent to your current address" inputMode="numeric" autoComplete="off" maxLength={6}
            error={confirm.formState.errors.old_otp?.message} {...confirm.register("old_otp", codeRule)} />
          <TextField label="Code sent to the new address" inputMode="numeric" autoComplete="off" maxLength={6}
            error={confirm.formState.errors.new_otp?.message} {...confirm.register("new_otp", codeRule)} />
          {error !== null && <ErrorNotice error={error} />}
          <Button type="submit" disabled={confirm.formState.isSubmitting}>
            {confirm.formState.isSubmitting ? "Checking…" : "Change email"}
          </Button>
          <button type="button" className="justify-self-start text-sm underline underline-offset-4" onClick={() => setChallenges(null)}>
            Start again
          </button>
        </form>
      )}
    </Section>
  );
}

// ---- Recovery codes ----

export function NewRecoveryCodes() {
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { totp_code: "" } });

  async function submit({ totp_code }: { totp_code: string }) {
    setError(null);
    form.reset({ totp_code: "" });
    try {
      setCodes((await unwrap(api.POST("/me/recovery-codes", { body: { totp_code } }))).recovery_codes);
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <Section id="recovery-codes" title="Recovery codes" description="New codes replace all your old ones. They're shown only once.">
      {codes ? (
        <RecoveryCodes codes={codes} doneLabel="Done" onDone={() => setCodes(null)} />
      ) : (
        <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
          <AuthenticatorCodeField error={form.formState.errors.totp_code?.message} {...form.register("totp_code", codeRule)} />
          {error !== null && <ErrorNotice error={error} />}
          <Button type="submit" disabled={form.formState.isSubmitting}>
            Get new recovery codes
          </Button>
        </form>
      )}
    </Section>
  );
}

// ---- Freeze ----

export function FreezeAccount() {
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { understood: false, totp_code: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit({ totp_code }: { totp_code: string }) {
    setError(null);
    form.resetField("totp_code");
    try {
      await unwrap(api.POST("/me/freeze", { body: { totp_code } }));
      endSession("frozen"); // the API has ended this session too
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <Section
      id="freeze"
      danger
      title="Freeze my account"
      description="If you think someone else has access, freeze your account: no money can leave it and you're signed out. You can still sign in to look at it. Only our staff can unfreeze it."
    >
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-0.5 size-4 accent-primary" {...form.register("understood", { required: "Tick this to confirm." })} />
          I understand that only SecureBank staff can unfreeze my account.
        </label>
        {errors.understood && <p role="alert" className="text-sm text-destructive">{errors.understood.message}</p>}
        <AuthenticatorCodeField error={errors.totp_code?.message} {...form.register("totp_code", codeRule)} />
        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" variant="destructive" disabled={isSubmitting}>
          {isSubmitting ? "Freezing…" : "Freeze my account"}
        </Button>
      </form>
    </Section>
  );
}
