import { AppShell } from "@/components/bank/AppShell";
import { RouteGuard } from "@/components/bank/RouteGuard";

export default function AuditLayout({ children }: LayoutProps<"/audit">) {
  return (
    <RouteGuard>
      <AppShell>{children}</AppShell>
    </RouteGuard>
  );
}
