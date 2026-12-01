import { AppShell } from "@/components/bank/AppShell";
import { RouteGuard } from "@/components/bank/RouteGuard";

// Onboarding: the guard also keeps each page to the current step.
export default function OnboardingLayout({ children }: LayoutProps<"/onboarding">) {
  return (
    <RouteGuard>
      <AppShell showNav={false}>{children}</AppShell>
    </RouteGuard>
  );
}
