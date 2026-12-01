"use client";

import { QueryClientProvider } from "@tanstack/react-query";
import { setNonce } from "get-nonce";

import { getQueryClient } from "@/lib/api/query-client";
import { SessionProvider } from "@/lib/session/session";

export function Providers({ nonce, children }: { nonce: string | null; children: React.ReactNode }) {
  // Radix's scroll lock adds a <style> tag when a dialog opens; get-nonce gives
  // it this page's CSP nonce, so the strict style-src allows it.
  // Browser only: on the server this module is shared by every request.
  if (nonce && typeof window !== "undefined") setNonce(nonce);

  return (
    <QueryClientProvider client={getQueryClient()}>
      <SessionProvider>{children}</SessionProvider>
    </QueryClientProvider>
  );
}
