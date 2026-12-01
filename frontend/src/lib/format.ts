// Display formatting. Times are always shown in India time (Asia/Kolkata).

const timeFormat = new Intl.DateTimeFormat("en-IN", {
  timeZone: "Asia/Kolkata",
  hour: "numeric",
  minute: "2-digit",
});

export function formatTime(epochMs: number): string {
  return timeFormat.format(epochMs);
}

const dateTimeFormat = new Intl.DateTimeFormat("en-IN", {
  timeZone: "Asia/Kolkata",
  dateStyle: "medium",
  timeStyle: "short",
});

// formatDateTime shows an API timestamp (RFC 3339) as a date and time in India.
export function formatDateTime(iso: string): string {
  return `${dateTimeFormat.format(Date.parse(iso))} IST`;
}

// formatCountdown shows a duration as m:ss, rounded up, never below 0:00.
export function formatCountdown(ms: number): string {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

const indiaDate = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kolkata" }); // en-CA: YYYY-MM-DD

// indiaToday is today's date in India as YYYY-MM-DD (the API's date filters).
export function indiaToday(now = Date.now()): string {
  return indiaDate.format(now);
}
