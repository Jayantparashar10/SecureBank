// A page heading; for onboarding, with where it sits in the five steps.
export function StepHeading({ step, title, children }: { step?: number; title: string; children?: React.ReactNode }) {
  return (
    <div className="grid gap-1">
      {step && <p className="text-sm text-muted-foreground">Step {step} of 5</p>}
      <h1 className="text-2xl font-semibold">{title}</h1>
      {children && <div className="text-sm text-muted-foreground">{children}</div>}
    </div>
  );
}
