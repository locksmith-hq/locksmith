// The words of the waiting list form when it could not save. Without an address (VITE_WAITLIST_URL) it says so instead of
// pretending to save anything.
import type { JoinResult } from "@locksmith/web-parts/waitlist";

export const MESSAGES: Record<Exclude<JoinResult, "joined" | "check">, string> = {
  invalid: "Check the email address. It should look like you@company.com.",
  closed: "The waiting list is not connected on this copy of the site, so nothing was saved.",
  busy: "Too many tries from here. Wait a minute, then join again.",
  failed: "The waiting list did not answer, so nothing was saved. Try again in a moment.",
};
