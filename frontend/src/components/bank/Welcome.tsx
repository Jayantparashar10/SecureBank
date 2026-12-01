"use client";

import { useSession } from "@/lib/session/session";

// A role home's heading, with the signed-in user's name.
export function Welcome({ title }: { title: string }) {
  const { data: me } = useSession();
  return (
    <div className="flex flex-col gap-1">
      <h1 className="text-2xl font-semibold">{title}</h1>
      {me && <p className="text-muted-foreground">Signed in as {me.user.full_name}.</p>}
    </div>
  );
}
