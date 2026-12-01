"use client";

import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { TextField } from "@/components/bank/TextField";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { applyFieldErrors } from "@/lib/api/errors";
import { PATTERNS, textField } from "@/lib/validation/rules";

// What a decision needs: a fresh authenticator code (request approval,
// release), a written reason (rejections, 1–500 characters), or nothing.
export type Needs = "code" | "reason" | "none";

type Props = {
  open: boolean;
  title: string;
  description: React.ReactNode;
  needs: Needs;
  confirmLabel: string;
  destructive?: boolean;
  onClose: () => void;
  // Sends the decision; resolves when done, throws the API's error otherwise.
  onConfirm: (value: { totp_code: string; reason: string }) => Promise<void>;
};

export function DecisionDialog({ open, onClose, ...rest }: Props) {
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>{open && <DecisionForm onClose={onClose} {...rest} />}</DialogContent>
    </Dialog>
  );
}

function DecisionForm({ title, description, needs, confirmLabel, destructive, onClose, onConfirm }: Omit<Props, "open">) {
  const [error, setError] = useState<unknown>(null);
  const form = useForm({ defaultValues: { totp_code: "", reason: "" } });
  const { errors, isSubmitting } = form.formState;

  async function submit(v: { totp_code: string; reason: string }) {
    setError(null);
    form.resetField("totp_code"); // a code works once
    try {
      await onConfirm({ totp_code: v.totp_code, reason: v.reason.trim() });
      onClose();
    } catch (err) {
      if (!applyFieldErrors(err, form.setError)) setError(err);
    }
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{description}</DialogDescription>
      </DialogHeader>
      <form onSubmit={(e) => void form.handleSubmit(submit)(e)} noValidate className="grid gap-4">
        {needs === "code" ? (
          <TextField label="Authenticator code" hint="A fresh 6-digit code from your app." inputMode="numeric" autoComplete="one-time-code" maxLength={6}
            error={errors.totp_code?.message}
            {...form.register("totp_code", { validate: (v) => PATTERNS.otp.test(v) || "Enter the 6-digit code." })} />
        ) : needs === "none" ? null : (
          <div className="grid gap-1.5">
            <Label htmlFor="decision-reason">Reason</Label>
            <textarea id="decision-reason" rows={3} maxLength={500} aria-invalid={errors.reason ? true : undefined}
              className="rounded-lg border border-input bg-transparent px-2 py-1 text-sm aria-invalid:border-destructive"
              {...form.register("reason", {
                validate: (v) => {
                  const t = v.trim();
                  if (!t) return "Give a reason.";
                  if ([...t].length > 500) return "Use at most 500 characters.";
                  return textField.safeParse(t).success || "Remove special control characters.";
                },
              })} />
            {errors.reason && <p role="alert" className="text-sm text-destructive">{errors.reason.message}</p>}
          </div>
        )}
        {error !== null && <ErrorNotice error={error} />}
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Back
          </Button>
          <Button type="submit" variant={destructive ? "destructive" : "default"} disabled={isSubmitting}>
            {isSubmitting ? "Saving…" : confirmLabel}
          </Button>
        </div>
      </form>
    </>
  );
}
