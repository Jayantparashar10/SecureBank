"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";
import { formatDateTime } from "@/lib/format";
import { useNotifications } from "@/lib/notifications/queries";

// Alerts for money in and out, sign-ins and security changes. Titles and
// bodies are plain text.
export default function NotificationsPage() {
  const queryClient = useQueryClient();
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [marking, setMarking] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const list = useNotifications(unreadOnly);
  const unread = list.data?.pages[0].unread_count ?? 0;

  async function markRead(id: string) {
    setError(null);
    setMarking(id);
    try {
      await unwrap(api.POST("/me/notifications/{notification_id}/read", { params: { path: { notification_id: id } } }));
      await queryClient.invalidateQueries({ queryKey: ["notifications"] });
    } catch (err) {
      setError(err);
    } finally {
      setMarking(null);
    }
  }

  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <h1 className="text-2xl font-semibold">Notifications</h1>
        {list.data && <p className="text-sm text-muted-foreground">{unread === 0 ? "All read" : `${unread} unread`}</p>}
      </div>

      <fieldset className="flex gap-4 text-sm">
        <legend className="sr-only">Show</legend>
        {[
          { value: false, label: "All" },
          { value: true, label: "Unread only" },
        ].map((o) => (
          <label key={o.label} className="flex items-center gap-1.5">
            <input type="radio" name="show" checked={unreadOnly === o.value} onChange={() => setUnreadOnly(o.value)} />
            {o.label}
          </label>
        ))}
      </fieldset>

      {error !== null && <ErrorNotice error={error} />}
      {list.isError ? (
        <ErrorNotice error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.data ? (
        <p role="status" className="text-sm text-muted-foreground">
          Loading…
        </p>
      ) : items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{unreadOnly ? "No unread notifications." : "No notifications yet."}</p>
      ) : (
        <>
          <ul aria-label="Notifications" className="divide-y rounded-lg border">
            {items.map((n) => (
              <li key={n.id} className="flex flex-wrap items-start justify-between gap-3 p-3 text-sm">
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <p className={n.read_at ? "font-medium" : "font-semibold"}>
                    {!n.read_at && <span className="sr-only">Unread: </span>}
                    {n.title}
                  </p>
                  <p className="break-words text-muted-foreground">{n.body}</p>
                  <p className="text-xs text-muted-foreground">{formatDateTime(n.created_at)}</p>
                </div>
                {!n.read_at && (
                  <Button size="sm" variant="outline" onClick={() => void markRead(n.id)} disabled={marking === n.id}>
                    Mark as read
                  </Button>
                )}
              </li>
            ))}
          </ul>
          {list.hasNextPage && (
            <Button variant="outline" onClick={() => void list.fetchNextPage()} disabled={list.isFetchingNextPage}>
              {list.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          )}
        </>
      )}
    </div>
  );
}
