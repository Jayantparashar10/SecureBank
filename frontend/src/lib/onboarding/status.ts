import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api/client";
import { unwrap } from "@/lib/api/errors";

export const STATUS_KEY = ["onboarding", "status"] as const;
export const STATUS_POLL_MS = 30_000;

// GET /onboarding/status: the step and the KYC review state. `poll` re-reads
// it every 30 s while the tab is visible (the pending page); each poll also
// extends the idle timeout.
export function useOnboardingStatus({ poll = false } = {}) {
  return useQuery({
    queryKey: STATUS_KEY,
    queryFn: () => unwrap(api.GET("/onboarding/status")),
    refetchInterval: poll ? STATUS_POLL_MS : false,
  });
}
