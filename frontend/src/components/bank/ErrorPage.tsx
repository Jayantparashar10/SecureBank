"use client";

import { Button } from "@/components/ui/button";
import { ApiError } from "@/lib/api/errors";

// The fallback for an unexpected error: a generic message and an ID to quote
// to support (the API's request ID, or the digest Next gives a server error,
// which matches its server log), never the error's message or stack.
export function ErrorPage({ error, retry }: { error: unknown; retry: () => void }) {
  const reference =
    error instanceof ApiError
      ? { label: "Request ID", value: error.requestId }
      : error instanceof Error && "digest" in error && typeof error.digest === "string"
        ? { label: "Error ID", value: error.digest }
        : null;
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col items-center justify-center gap-4 px-4 py-10 text-center">
      <div role="alert" className="grid gap-2">
        <h1 className="text-2xl font-semibold">Something went wrong</h1>
        <p className="text-muted-foreground">This page couldn&apos;t be shown. Try again, or go back to the home page.</p>
        {reference?.value && (
          <p className="text-sm text-muted-foreground">
            {reference.label}: <span className="font-mono">{reference.value}</span>
          </p>
        )}
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        <Button onClick={retry}>Try again</Button>
        <Button asChild variant="outline">
          {/* A plain link on purpose: a full page load leaves the broken state behind. */}
          {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
          <a href="/">Go to the home page</a>
        </Button>
      </div>
    </main>
  );
}
