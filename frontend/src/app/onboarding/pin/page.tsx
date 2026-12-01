"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StepHeading } from "@/components/bank/StepHeading";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import { refreshSession } from "@/lib/session/session";
import { pinSchema } from "@/lib/validation/rules";

const pinInput = { type: "password", inputMode: "numeric", autoComplete: "off", maxLength: 6 } as const;

export default function PinPage() {
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ resolver: zodResolver(pinSchema), defaultValues: { pin: "", pin_confirm: "" } });
  const { errors, isSubmitting } = form.formState;

  const onSubmit = form.handleSubmit(async (body) => {
    setError(null);
    form.reset({ pin: "", pin_confirm: "" }); // the PIN leaves the form as soon as it is sent
    try {
      await unwrap(api.POST("/onboarding/pin", { body }));
      await refreshSession();
    } catch (err) {
      if (applyFieldErrors(err, form.setError)) return;
      if (err instanceof ApiError && err.status === 409) return void refreshSession(); // set elsewhere
      setError(err);
    }
  });

  return (
    <div className="mx-auto grid max-w-md gap-6">
      <StepHeading step={3} title="Set your transaction PIN">
        You&apos;ll enter it to approve every transfer.
      </StepHeading>
      <form onSubmit={onSubmit} noValidate className="grid gap-4">
        <TextField
          label="PIN"
          {...pinInput}
          hint="6 digits. Avoid easy PINs: repeated digits or pairs (111111, 121212), repeated triples (123123), runs (123456, 654321) and the last 6 digits of your mobile number."
          error={errors.pin?.message}
          {...form.register("pin")}
        />
        <TextField label="Confirm PIN" {...pinInput} error={errors.pin_confirm?.message} {...form.register("pin_confirm")} />
        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Saving…" : "Set PIN"}
        </Button>
      </form>
    </div>
  );
}
