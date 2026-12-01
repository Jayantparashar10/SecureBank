import { AppShell } from "@/components/bank/AppShell";
import { RouteGuard } from "@/components/bank/RouteGuard";

// Customer banking pages, plus notifications and settings (staff too; see access.ts).
export default function BankLayout({ children }: LayoutProps<"/">) {
  return (
    <RouteGuard>
      <AppShell>{children}</AppShell>
    </RouteGuard>
  );
}
