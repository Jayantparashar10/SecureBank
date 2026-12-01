"use client";

import { getNonce } from "get-nonce";
import { REGEXP_ONLY_DIGITS } from "input-otp";
import { useSyncExternalStore } from "react";

import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp";

const subscribe = () => () => {};

type Props = {
  id: string;
  value: string;
  onChange: (value: string) => void;
  invalid?: boolean;
  describedBy?: string;
  disabled?: boolean;
};

// Six boxes for a 6-digit code: digits only, paste works, and the browser can
// fill it from an SMS or email (autocomplete="one-time-code").
// input-otp sets inline styles, which the strict CSP refuses in server HTML, so
// it renders in the browser only (React sets them through the CSSOM, which is
// allowed); its <style> tag gets the page nonce.
export function OtpInput({ id, value, onChange, invalid, describedBy, disabled }: Props) {
  const browser = useSyncExternalStore(subscribe, () => true, () => false);
  if (!browser) return <div className="h-8" />;
  return (
    <InputOTP
      id={id}
      maxLength={6}
      pattern={REGEXP_ONLY_DIGITS}
      inputMode="numeric"
      autoComplete="one-time-code"
      value={value}
      onChange={onChange}
      disabled={disabled}
      nonce={getNonce()}
      noScriptCSSFallback={null}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
    >
      <InputOTPGroup>
        {[0, 1, 2, 3, 4, 5].map((i) => (
          <InputOTPSlot key={i} index={i} aria-invalid={invalid || undefined} className="size-10 text-base" />
        ))}
      </InputOTPGroup>
    </InputOTP>
  );
}
