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
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import { finishSignIn, setPendingSignIn } from "@/lib/session/sign-in";
import { loginSchema } from "@/lib/validation/rules";

type Form = z.infer<typeof loginSchema>;

const SITE_KEY = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY;

// The first sign-in step. Wrong ID and wrong password get the API's one
// generic message; from the 3rd failure the API asks for the CAPTCHA
// (`captcha_required`); the 5th locks the ID and says until when.
export function LoginForm() {
  const router = useRouter();
  const captcha = useRef<TurnstileInstance>(null);
  const [needCaptcha, setNeedCaptcha] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const form = useForm<Form>({
    resolver: zodResolver(loginSchema),
    defaultValues: { customer_id: "", password: "", captcha_token: "" },
  });
  const { errors, isSubmitting } = form.formState;

  async function submit({ customer_id, password, captcha_token }: Form) {
    setError(null);
    if (needCaptcha && !captcha_token) {
      form.setError("captcha_token", { message: "Complete the check above the button." });
      return;
    }
    form.resetField("password");
    try {
      const body = { customer_id, password, ...(captcha_token ? { captcha_token } : {}) };
      const res = await unwrap(api.POST("/auth/login", { body }));
      resetCsrf(); // the session was renewed and its token rotated
      if (res.next === "onboarding") return void (await finishSignIn(router));
      setPendingSignIn(
        res.next === "totp_enroll" && res.challenge_id
          ? { next: "totp_enroll", challengeId: res.challenge_id }
          : { next: "totp" },
      );
      router.push("/login/verify");
    } catch (err) {
      // A CAPTCHA token works once.
      captcha.current?.reset();
      form.setValue("captcha_token", "");
      if (err instanceof ApiError && err.code === "captcha_required") setNeedCaptcha(true);
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
      <TextField
        label="Customer ID"
        autoComplete="username"
        autoCapitalize="characters"
        spellCheck={false}
        placeholder="SB12345678"
        error={errors.customer_id?.message}
        {...form.register("customer_id", { setValueAs: (v: string) => v.trim().toUpperCase() })}
      />
      <TextField
        label="Password"
        type="password"
        autoComplete="current-password"
        error={errors.password?.message}
        {...form.register("password")}
      />

      {needCaptcha && (
        <div className="grid gap-1.5">
          {SITE_KEY ? (
            <Turnstile
              ref={captcha}
              siteKey={SITE_KEY}
              options={{ action: "login", theme: "auto" }}
              onSuccess={(token) => {
                form.setValue("captcha_token", token);
                form.clearErrors("captcha_token");
              }}
              onExpire={() => form.setValue("captcha_token", "")}
              onError={() => form.setValue("captcha_token", "")}
            />
          ) : (
            <p role="alert" className="text-sm text-destructive">The CAPTCHA isn&apos;t configured, so sign-in is unavailable.</p>
          )}
          {errors.captcha_token && <p role="alert" className="text-sm text-destructive">{errors.captcha_token.message}</p>}
        </div>
      )}

      {error !== null && <ErrorNotice error={error} />}
      <Button type="submit" disabled={isSubmitting}>
        {isSubmitting ? "Signing in…" : "Sign in"}
      </Button>
      <p className="text-sm text-muted-foreground">
        New to SecureBank?{" "}
        <Link href="/register" prefetch={false} className="underline underline-offset-4">
          Open an account
        </Link>
      </p>
    </form>
  );
}
