import Link from "next/link";

import { Button } from "@/components/ui/button";

// Replaces Next's built-in 404, whose inline styles break the strict CSP.
// No API call was made, so there is no request ID to show; pages that get a
// 404 from the API show it with its request ID (ErrorNotice).
export default function NotFound() {
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col items-center justify-center gap-4 px-4 py-10 text-center">
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <p className="text-muted-foreground">The page you asked for doesn&apos;t exist. Check the address, or go back to the home page.</p>
      <Button asChild variant="outline">
        <Link href="/" prefetch={false}>Go to the home page</Link>
      </Button>
    </main>
  );
}
