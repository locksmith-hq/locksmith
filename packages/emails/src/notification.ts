// The email of one console notification, in the Locksmith layout. It says what it is given and looks nothing up:
// the API (Rust) writes the words. The API does not run React: `src/template.ts` renders this component once per
// tone with placeholders, and the API fills that template in. Change this file, then run
//   npm run templates -w @locksmith/emails
import { render } from "@react-email/components";
import { createElement as h } from "react";
import { Action, Details, Eyebrow, Layout, Paragraph, Title } from "./brand.js";

/** How loud the line above the title is: `urgent` needs someone now, `warning` may need someone. */
export type NotificationTone = "brand" | "warning" | "urgent";
export const NOTIFICATION_TONES: readonly NotificationTone[] = ["brand", "warning", "urgent"];

export interface NotificationEmailProps {
  /** The workspace's name, beside the logo. */
  workspace: string;
  /** The product area, above the title. */
  product: string;
  /** A small picture before the product: the shield beside "Security". */
  icon?: "shield" | null;
  tone: NotificationTone;
  title: string;
  /** One or two sentences; also the line an inbox shows next to the subject. */
  body: string;
  /** The facts of the event, as label and value. */
  rows: readonly (readonly [string, string])[];
  /** Where the button goes, or null for no button. */
  href: string | null;
  /** What the button says: "Open in Locksmith" unless something more exact fits. */
  action?: string | null;
  /** Why the person gets this email. */
  footer: string;
}

export function NotificationEmail(p: NotificationEmailProps) {
  return h(
    Layout,
    { preview: p.body, tag: p.workspace, footer: p.footer },
    h(Eyebrow, { tone: p.tone, icon: p.icon ?? null }, p.product),
    h(Title, null, p.title),
    h(Paragraph, null, p.body),
    h(Details, { rows: p.rows }),
    p.href ? h(Action, { href: p.href }, p.action ?? "Open in Locksmith") : null,
  );
}

export const renderNotificationEmail = (p: NotificationEmailProps): Promise<string> => render(h(NotificationEmail, p));
