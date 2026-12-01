import { AppShell } from "@/components/bank/AppShell";
import { RouteGuard } from "@/components/bank/RouteGuard";

export default function StaffLayout({ children }: LayoutProps<"/staff">) {
  return (
    <RouteGuard>
      <AppShell>{children}</AppShell>
    </RouteGuard>
  );
}
