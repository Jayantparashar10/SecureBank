"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { Turnstile, type TurnstileInstance } from "@marsidev/react-turnstile";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { api, resetCsrf } from "@/lib/api/client";
import { applyFieldErrors, unwrap } from "@/lib/api/errors";
import { getQueryClient } from "@/lib/api/query-client";
import { rememberChallenge } from "@/lib/onboarding/challenge";
import { SESSION_KEY } from "@/lib/session/session";
import { registerSchema } from "@/lib/validation/rules";

type Form = z.infer<typeof registerSchema>;

const SITE_KEY = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY;

export default function RegisterPage() {
  const router = useRouter();
  const captcha = useRef<TurnstileInstance>(null);
  const [error, setError] = useState<unknown>(null);
  const form = useForm<Form>({
    resolver: zodResolver(registerSchema),
    defaultValues: { full_name: "", email: "", mobile: "", password: "", captcha_token: "" },
  });
  const { errors, isSubmitting } = form.formState;

  async function submit(values: Form) {
    setError(null);
    try {
      const { challenge_id } = await unwrap(api.POST("/auth/register", { body: values }));
      rememberChallenge(challenge_id);
      // The session is now onboarding and the CSRF token has rotated.
      resetCsrf();
      getQueryClient().removeQueries({ queryKey: SESSION_KEY });
      router.push("/onboarding/verify-email");
    } catch (err) {
      // A CAPTCHA token works once, so every refusal needs a new one.
      captcha.current?.reset();
      form.setValue("captcha_token", "");
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <main className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center gap-6 px-4 py-10">
      <div className="grid gap-1">
        <h1 className="text-2xl font-semibold">Open an account</h1>
        <p className="text-sm text-muted-foreground">
          SecureBank is a demo: accounts hold virtual money only. Already registered?{" "}
          <Link href="/login" prefetch={false} className="underline underline-offset-4">
            Sign in
          </Link>{" "}
          to continue where you left off.
        </p>
      </div>

      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        <TextField label="Full name" autoComplete="name" error={errors.full_name?.message} {...form.register("full_name")} />
        <TextField
          label="Email"
          type="email"
          autoComplete="email"
          error={errors.email?.message}
          {...form.register("email")}
        />
        <TextField
          label="Mobile number"
          type="tel"
          inputMode="numeric"
          autoComplete="tel-national"
          maxLength={10}
          hint="10 digits, without +91."
          error={errors.mobile?.message}
          {...form.register("mobile")}
        />
        <TextField
          label="Password"
          type="password"
          autoComplete="new-password"
          hint="At least 10 characters; a few unrelated words work well. It can't contain your email address, and we refuse passwords known from data breaches (only part of a hash of it is checked)."
          error={errors.password?.message}
          {...form.register("password")}
        />

        <div className="grid gap-1.5">
          {SITE_KEY ? (
            <Turnstile
              ref={captcha}
              siteKey={SITE_KEY}
              options={{ action: "register", theme: "auto" }}
              onSuccess={(token) => form.setValue("captcha_token", token, { shouldValidate: true })}
              onExpire={() => form.setValue("captcha_token", "")}
              onError={() => form.setValue("captcha_token", "")}
            />
          ) : (
            <p role="alert" className="text-sm text-destructive">The CAPTCHA isn&apos;t configured, so sign-up is unavailable.</p>
          )}
          {errors.captcha_token && <p role="alert" className="text-sm text-destructive">{errors.captcha_token.message}</p>}
        </div>

        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting || !SITE_KEY}>
          {isSubmitting ? "Creating your account…" : "Create account"}
        </Button>
      </form>
    </main>
  );
}
