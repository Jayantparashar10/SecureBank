import { Button } from "@/components/ui/button";
import { ApiError } from "@/lib/api/errors";

// The API's own message and the request ID, never a stack or raw body.
export function ErrorNotice({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof ApiError ? error.message : "Something went wrong. Please try again.";
  const requestId = error instanceof ApiError ? error.requestId : null;
  return (
    <div role="alert" className="flex flex-col items-start gap-2 rounded-lg border border-destructive/30 p-4 text-sm">
      <p>{message}</p>
      {requestId && <p className="text-muted-foreground">Request ID: {requestId}</p>}
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      )}
    </div>
  );
}
