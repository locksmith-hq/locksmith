/** What an invite link's page and the sign-in page say about an open invite. */
import type { InviteInfo } from "./SignIn";

/**
 * Who an open invite is for, and to which workspace and role. "gone" is a link the API does not know (used, cancelled,
 * expired or mistyped), and "failed" one that could not be asked about, which says nothing about the invite.
 */
export type InviteRead = InviteInfo | "gone" | "failed";

export async function previewInvite(base: string, token: string): Promise<InviteRead> {
  try {
    const r = await fetch(`${base}/v1/invites/preview`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
      cache: "no-store",
    });
    if (r.status === 404) return "gone";
    if (!r.ok) return "failed";
    const body = (await r.json()) as { email?: unknown; workspace?: unknown; role?: unknown; sign_in?: unknown };
    if (typeof body.email !== "string") return "failed";
    const text = (v: unknown) => (typeof v === "string" && v ? v : undefined);
    return {
      email: body.email,
      workspace: text(body.workspace),
      role: text(body.role),
      ssoOnly: body.sign_in === "single_sign_on",
    };
  } catch {
    return "failed";
  }
}
