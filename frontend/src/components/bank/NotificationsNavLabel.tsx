"use client";

import { Bell } from "lucide-react";

import { useUnreadCount } from "@/lib/notifications/queries";

// The nav's notifications item: a bell with the unread count.
export function NotificationsNavLabel({ poll }: { poll: boolean }) {
  const { data: unread } = useUnreadCount(poll);
  return (
    <span className="inline-flex items-center gap-1">
      <Bell aria-hidden="true" className="size-4" />
      Notifications
      {!!unread && (
        <span
          data-testid="unread-count"
          className="ml-0.5 rounded-full bg-primary px-1.5 text-xs leading-5 font-medium text-primary-foreground"
        >
          {unread > 99 ? "99+" : unread}
          <span className="sr-only"> unread</span>
        </span>
      )}
    </span>
  );
}
