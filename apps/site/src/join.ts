// The waiting list: one POST with the email. The endpoint is not part of this repository (it is a small function
// in the private one), so its address comes from VITE_WAITLIST_URL at build time. Without it the form says so
// instead of pretending to save anything. The docs site has the same form (apps/docs/src/waitlist.ts).

/** `check`: saved, and a confirmation email is on its way (double opt-in). `joined`: saved. */
export type JoinResult = "joined" | "check" | "invalid" | "closed" | "busy" | "failed";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export const validEmail = (email: string) => email.length <= 254 && EMAIL.test(email);

export const MESSAGES: Record<Exclude<JoinResult, "joined" | "check">, string> = {
  invalid: "Check the email address. It should look like you@company.com.",
  closed: "The waiting list is not connected on this copy of the site, so nothing was saved.",
  busy: "Too many tries from here. Wait a minute, then join again.",
  failed: "The waiting list did not answer, so nothing was saved. Try again in a moment.",
};

export async function join(
  email: string,
  /** A field people cannot see. A value in it means a script filled the form. */
  trap = "",
  url: string | undefined = import.meta.env.VITE_WAITLIST_URL,
  send: typeof fetch = fetch,
): Promise<JoinResult> {
  const address = email.trim();
  if (!validEmail(address)) return "invalid";
  // Tell a script it worked and send nothing.
  if (trap) return "joined";
  if (!url) return "closed";
  try {
    const res = await send(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: address, source: "site" }),
      // A list that never answers must not leave the form spinning.
      signal: AbortSignal.timeout(10_000),
    });
    if (res.ok) {
      const body = (await res.json().catch(() => ({}))) as { confirm?: unknown };
      return body.confirm === true ? "check" : "joined";
    }
    if (res.status === 400 || res.status === 422) return "invalid";
    if (res.status === 429) return "busy";
    return "failed";
  } catch {
    return "failed";
  }
}
