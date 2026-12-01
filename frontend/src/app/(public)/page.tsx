import Link from "next/link";

import { Button } from "@/components/ui/button";

export default function Home() {
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col items-center justify-center gap-6 px-4 text-center">
      <h1 className="text-3xl font-semibold tracking-tight">SecureBank</h1>
      <p className="text-muted-foreground">
        A simulated digital bank. Every balance is virtual; no real money moves.
      </p>
      <div className="flex gap-3">
        <Button asChild>
          <Link href="/login" prefetch={false}>Sign in</Link>
        </Button>
        <Button asChild variant="outline">
          <Link href="/register" prefetch={false}>Open account</Link>
        </Button>
      </div>
    </main>
  );
}
