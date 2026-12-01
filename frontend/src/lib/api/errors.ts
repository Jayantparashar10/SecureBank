import type { FieldValues, Path, UseFormSetError } from "react-hook-form";

import type { components } from "./schema";

type Envelope = components["schemas"]["Error"];
export type ErrorCode = components["schemas"]["ErrorCode"] | "network";

const GENERIC = "Something went wrong. Please try again.";

// Every non-2xx response, and every network failure, becomes an ApiError.
// `message` is the API's own text, safe to show; never a stack or raw body.
export class ApiError extends Error {
  readonly status: number; // 0 for a network failure
  readonly code: ErrorCode;
  readonly fields: Record<string, string>;
  readonly requestId: string | null;
  readonly retryAfter: number | null; // seconds, from Retry-After (429, timed 423)

  constructor(
    status: number,
    code: ErrorCode,
    message: string,
    fields: Record<string, string> = {},
    requestId: string | null = null,
    retryAfter: number | null = null,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.requestId = requestId;
    this.retryAfter = retryAfter;
  }
}

function isEnvelope(body: unknown): body is Envelope {
  const e = (body as Envelope | null)?.error;
  return typeof e?.code === "string" && typeof e.message === "string";
}

export function toApiError(response: Response, body: unknown): ApiError {
  const retry = Number(response.headers.get("Retry-After"));
  const retryAfter = Number.isInteger(retry) && retry > 0 ? retry : null;
  const headerId = response.headers.get("X-Request-ID");
  if (isEnvelope(body)) {
    const { code, message, fields } = body.error;
    return new ApiError(response.status, code, message, fields ?? {}, body.request_id || headerId, retryAfter);
  }
  return new ApiError(response.status, "internal", GENERIC, {}, headerId, retryAfter);
}

// unwrap turns an openapi-fetch call into its data, or throws an ApiError.
// Query hooks and mutations call the API through it.
export async function unwrap<D>(call: Promise<{ data?: D; error?: unknown; response: Response }>): Promise<D> {
  let result: { data?: D; error?: unknown; response: Response };
  try {
    result = await call;
  } catch {
    throw new ApiError(0, "network", "Can't reach SecureBank. Check your connection and try again.");
  }
  if (!result.response.ok) throw toApiError(result.response, result.error);
  return result.data as D;
}

// applyFieldErrors puts a 422's per-field messages on the form's inputs; the
// user's input is kept. Returns false when the error has no field messages.
export function applyFieldErrors<T extends FieldValues>(err: unknown, setError: UseFormSetError<T>): boolean {
  if (!(err instanceof ApiError) || err.status !== 422) return false;
  const entries = Object.entries(err.fields);
  // Focus the first rejected field, so a screen reader reads its label and error.
  entries.forEach(([field, message], i) => setError(field as Path<T>, { type: "server", message }, { shouldFocus: i === 0 }));
  return entries.length > 0;
}
