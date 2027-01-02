// Share links: making and opening one.
import type { Client, Share } from "@locksmith/control-plane-client";
import * as seed from "../data";
import { ids, secs } from "./ids";
import { loadSealer } from "./seal";

/** What a new share link says about itself: its label, how long it lives and how often it opens. */
export interface ShareInput {
  label: string;
  /** Seconds until it expires (60 to five years); null: no expiration. */
  ttl: number | null;
  /** 1 to 999; null: no view limit. */
  views: number | null;
}

export const shareBody = (input: ShareInput, link: { publicKey: string; lookup: string }) => ({
  label: input.label,
  expires_in_seconds: input.ttl,
  max_views: input.views,
  lookup: link.lookup,
  link_public_key: link.publicKey,
});

/** The link that opens a share: the console's own address, with the link key after `#` so no server sees it. */
export const linkFor = (key: string) => `${location.origin}${location.pathname}#/s/${key}`;

export function toShare(s: Share): seed.Share {
  const secret = s.secret_id ? seed.secrets.find((x) => x.id === s.secret_id) : undefined;
  const project = s.project_id ? [...ids.project].find(([, v]) => v === s.project_id)?.[0] : undefined;
  return {
    id: s.id,
    label: s.label,
    by: s.created_by_email ?? (s.created_by ? "A former member" : "Locksmith"),
    created: secs(s.created_at),
    expires: s.expires_at ? secs(s.expires_at) : null,
    views: s.views,
    maxViews: s.max_views ?? null,
    state: s.state as seed.Share["state"],
    ...(project ? { project } : {}),
    ...(s.kind === "secret"
      ? {
          secret: secret
            ? { project: secret.project, env: secret.env, name: secret.name }
            : {
                project: "",
                env: "",
                name: s.secret_name ?? "A secret you cannot see",
              },
          version: s.version,
        }
      : {}),
  };
}

/**
 * Whether a share link still opens, without counting a view. Only the API's `404` or a cut-off key says no: when the
 * check itself fails, the page still offers to open the link.
 */
export async function sharedLinkOpens(client: Client, key: string): Promise<boolean> {
  // 32 bytes as base64url.
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) return false;
  try {
    const { shareLookup } = await loadSealer();
    await client.checkShare(await shareLookup(key));
    return true;
  } catch (e) {
    return (e as { status?: number } | null)?.status !== 404;
  }
}

/**
 * Opens a share link (the `#/s/<key>` page). Needs no sign-in: the lookup is a hash of the key, and the key itself
 * never leaves this browser. Counts a view, so call it only when the person asks to see the value.
 */
export async function openSharedLink(
  client: Client,
  key: string,
): Promise<{
  label: string;
  value: string;
  expires: number | null;
  viewsLeft: number | null;
}> {
  const { openShare, shareLookup } = await loadSealer();
  const m = await client.openShare(await shareLookup(key));
  return {
    label: m.label,
    value: await openShare(key, m),
    expires: m.expires_at ? secs(m.expires_at) : null,
    viewsLeft: m.views_left ?? null,
  };
}
