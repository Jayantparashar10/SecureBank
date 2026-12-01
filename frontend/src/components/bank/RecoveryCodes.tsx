"use client";

import { useState } from "react";

import { Button } from "@/components/ui/button";

// Recovery codes, shown once: download them, tick "saved", then continue.
// The codes live only in the caller's state (never cached or stored).
export function RecoveryCodes({ codes, onDone, doneLabel = "Continue" }: { codes: string[]; onDone: () => void; doneLabel?: string }) {
  const [saved, setSaved] = useState(false);

  function download() {
    const text = `SecureBank recovery codes\nEach code works once, if you lose your authenticator app.\n\n${codes.join("\n")}\n`;
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "securebank-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <ol aria-label="Recovery codes" className="grid grid-cols-2 gap-2 rounded-lg border p-4 font-mono text-sm">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ol>
      <Button type="button" variant="outline" onClick={download}>
        Download .txt
      </Button>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-0.5 size-4 accent-primary"
          checked={saved}
          onChange={(e) => setSaved(e.target.checked)}
        />
        I have saved these codes somewhere safe.
      </label>
      <Button onClick={onDone} disabled={!saved}>
        {doneLabel}
      </Button>
    </>
  );
}
