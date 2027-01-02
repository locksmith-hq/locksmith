// The waiting list: one POST with the email, from the form of the landing page and the one of the docs. The endpoint is
// not part of this repository (it is a small function in the private one), so each site gets its address from
// VITE_WAITLIST_URL when it is built.

/** `check`: saved, and a confirmation email is on its way (double opt-in). `joined`: saved. */
export type JoinResult = "joined" | "check" | "invalid" | "closed" | "busy" | "failed";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export const validEmail = (email: string) => email.length <= 254 && EMAIL.test(email);

export async function join(
  email: string,
  /** Which site the form is on. */
  source: "site" | "docs",
  /** A field people cannot see. A value in it means a script filled the form. */
  trap: string,
  url: string | undefined,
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
      body: JSON.stringify({ email: address, source }),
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
