// The Locksmith Cloud waiting list from the docs: the same POST as the landing page's form (apps/site/src/join.ts).
// The endpoint is in the private repository; its address comes from VITE_WAITLIST_URL when the site is built. Without
// it the docs show the notice and no form.

/** `check`: saved, and a confirmation email is on its way. `joined`: saved. */
export type JoinResult = "joined" | "check" | "invalid" | "busy" | "failed";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export const WAITLIST_URL: string | undefined = import.meta.env.VITE_WAITLIST_URL || undefined;

const validEmail = (email: string) => email.length <= 254 && EMAIL.test(email);

export const MESSAGES: Record<Exclude<JoinResult, "joined" | "check">, string> = {
  invalid: "Enter an email address, such as you@example.com.",
  busy: "Too many tries from here. Wait a minute, then join again.",
  failed: "The waiting list did not answer, so nothing was saved. Try again in a moment.",
};

export async function join(email: string, trap: string, url: string, send: typeof fetch = fetch): Promise<JoinResult> {
  const address = email.trim();
  if (!validEmail(address)) return "invalid";
  // A script filled the hidden field: tell it it worked and send nothing.
  if (trap) return "joined";
  try {
    const res = await send(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: address, source: "docs" }),
      // A hung request ends as "failed" instead of spinning.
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
