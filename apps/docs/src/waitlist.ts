// The Locksmith Cloud waiting list in the docs. Without the address of its endpoint the docs show the notice and no form.
import type { JoinResult } from "@locksmith/web-parts/waitlist";

export const WAITLIST_URL: string | undefined = import.meta.env.VITE_WAITLIST_URL || undefined;

export const MESSAGES: Record<Exclude<JoinResult, "joined" | "check" | "closed">, string> = {
  invalid: "Enter an email address, such as you@example.com.",
  busy: "Too many tries from here. Wait a minute, then join again.",
  failed: "The waiting list did not answer, so nothing was saved. Try again in a moment.",
};
