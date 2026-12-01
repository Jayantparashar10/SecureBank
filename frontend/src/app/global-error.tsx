"use client";

import { ErrorPage } from "@/components/bank/ErrorPage";
import "./globals.css";

// When the root layout itself fails: Next renders this as the whole document,
// without the root layout's styles, so it brings its own.
export default function GlobalError({ error, retry }: { error: unknown; retry: () => void }) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="flex min-h-full flex-col">
        <title>Something went wrong · SecureBank</title>
        <ErrorPage error={error} retry={retry} />
      </body>
    </html>
  );
}
