import {
  Action,
  Details,
  Eyebrow,
  Layout,
  LOGO_IMAGES,
  Paragraph,
  Title,
  render,
  type InlineImage,
} from "@locksmith/emails";
import { createElement as h } from "react";
import { describe } from "./describe.js";
import type { NotificationPayload } from "./notifications.schemas.js";

export interface RenderedEmail {
  subject: string;
  html: string;
  text: string;
  /** The logo, sent inline (the HTML names it as `cid:`). */
  inline: readonly InlineImage[];
}

/** A console address for a payload's route, or null when the deployment did not say where its console is. */
function consoleLink(consoleUrl: string | undefined, route: string): string | null {
  if (!consoleUrl) return null;
  return `${consoleUrl.replace(/\/+$/, "")}/#${route.startsWith("/") ? route : `/${route}`}`;
}

/**
 * The email for one notification, in the Locksmith email layout (@locksmith/emails: the console's logo, font and
 * colours, light and dark), written from the allow-listed payload only (the same words as the inbox). `workspace`
 * is the org's name, shown so a person in several workspaces knows which one.
 */
export async function renderNotificationEmail(
  p: NotificationPayload,
  opts: { workspace: string; consoleUrl?: string | undefined },
): Promise<RenderedEmail> {
  const d = describe(p);
  const href = consoleLink(opts.consoleUrl, p.link);
  const when = new Date(p.occurred_at).toUTCString();
  const by = p.actor ? (p.actor.type === "service" ? "Locksmith" : p.actor.name) : null;
  const rows: [string, string][] = [
    ["Workspace", opts.workspace],
    ...(by ? [["By", by] as [string, string]] : []),
    ...(p.object_name ? [[p.kind === "honey.triggered" ? "Secret" : "Agent", p.object_name] as [string, string]] : []),
    ["When", when],
  ];
  const urgent = d.level === "urgent";
  const subject = `${urgent ? "Action needed: " : ""}${d.title}`.replace(/\s+/g, " ").slice(0, 200);
  const footer =
    "You get this email because you own this workspace in Locksmith. An owner can turn email alerts off in " +
    "Notifications, in the console.";
  const doc = h(
    Layout,
    { preview: d.body, tag: opts.workspace, footer },
    h(Eyebrow, { tone: urgent ? "urgent" : d.level === "action" ? "warning" : "brand" }, d.product),
    h(Title, null, d.title),
    h(Paragraph, null, d.body),
    h(Details, { rows }),
    href ? h(Action, { href }, "Open in Locksmith") : null,
  );
  const text = [
    `${opts.workspace} · ${d.product}`,
    "",
    d.title,
    "",
    d.body,
    "",
    when,
    ...(href ? ["", `Open in Locksmith: ${href}`] : []),
    "",
    "--",
    footer,
    "",
  ].join("\n");
  return { subject, html: await render(doc), text, inline: LOGO_IMAGES };
}
