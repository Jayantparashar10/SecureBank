"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS = [
  { href: "/settings/security", label: "Security" },
  { href: "/settings/sessions", label: "Sessions and devices" },
];

export function SettingsNav() {
  const pathname = usePathname();
  return (
    <nav aria-label="Settings" className="flex gap-4 border-b text-sm">
      {LINKS.map((l) => (
        <Link
          key={l.href}
          href={l.href}
          prefetch={false}
          aria-current={pathname === l.href ? "page" : undefined}
          className="-mb-px border-b-2 border-transparent pb-2 text-muted-foreground aria-[current=page]:border-foreground aria-[current=page]:text-foreground"
        >
          {l.label}
        </Link>
      ))}
    </nav>
  );
}
