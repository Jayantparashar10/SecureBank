import { isServer, QueryClient } from "@tanstack/react-query";

import { ApiError } from "./errors";

function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      // Queries are GETs: retry network and 5xx failures, never a 4xx answer.
      queries: {
        retry: (failures, err) => failures < 2 && !(err instanceof ApiError && err.status >= 400 && err.status < 500),
      },
      // Writes are never retried automatically.
      mutations: { retry: false },
    },
  });
}

let browserClient: QueryClient | undefined;

// One in-memory cache per browser tab (cleared on sign-out); a fresh one per server render.
export function getQueryClient(): QueryClient {
  if (isServer) return makeQueryClient();
  browserClient ??= makeQueryClient();
  return browserClient;
}
