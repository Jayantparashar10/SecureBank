"use client";

import { ErrorPage } from "@/components/bank/ErrorPage";

// Replaces Next's built-in error page (its inline styles break the strict CSP).
export default function Error({ error, retry }: { error: unknown; retry: () => void }) {
  return <ErrorPage error={error} retry={retry} />;
}
