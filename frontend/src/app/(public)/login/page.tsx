import { LoginForm } from "./LoginForm";

// /login: why the user arrived (a neutral message per reason), then the form.

const MESSAGES: Record<string, string> = {
  timeout: "You were signed out because the session was inactive or reached its time limit.",
  expired: "Your session has ended. Please sign in again.",
  "signed-out": "You have signed out.",
  approved: "Your account is ready. Sign in again to start banking.",
  frozen: "Your account is frozen and you were signed out. No money can leave it. You can still sign in to view it; contact us to unfreeze it.",
};

export default async function LoginPage(props: PageProps<"/login">) {
  const { reason } = await props.searchParams;
  const message = typeof reason === "string" && Object.hasOwn(MESSAGES, reason) ? MESSAGES[reason] : null;

  return (
    <main className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 px-4 py-10">
      <h1 className="text-2xl font-semibold">Sign in</h1>
      {message && (
        <p role="status" className="rounded-lg border bg-muted px-3 py-2 text-sm">
          {message}
        </p>
      )}
      <LoginForm />
    </main>
  );
}
