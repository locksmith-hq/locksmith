// The email of one console notification, in the Locksmith layout. It says what it is given and looks nothing up:
// the API (Rust) writes the words. The API does not run React: `src/template.ts` renders this component once per
// tone with placeholders, and the API fills that template in. Change this file, then run
//   npm run templates -w @locksmith/emails
import { render } from "@react-email/components";
import { createElement as h } from "react";
import { Action, Code, Details, Eyebrow, Layout, Paragraph, Steps, Title } from "./brand.js";
import type { IconName } from "./icon.js";

/** How loud the line above the title is: `urgent` needs someone now, `warning` may need someone. */
export type NotificationTone = "brand" | "warning" | "urgent";
export const NOTIFICATION_TONES: readonly NotificationTone[] = ["brand", "warning", "urgent"];

export interface NotificationEmailProps {
  /** The workspace's name. Only the plain-text form starts with it: here a row says it where it matters. */
  workspace: string;
  /** The product area, above the title. */
  product: string;
  /** A small picture before the product: a card beside "Billing". */
  icon?: IconName | null;
  tone: NotificationTone;
  title: string;
  /** Something is broken: a red warning sign before the title. Its tone is `urgent`. */
  failed?: boolean;
  /** One or two sentences; also the line an inbox shows next to the subject, after the code when there is one. */
  body: string;
  /** A one-time code, shown large under the body. */
  code?: string | null;
  /** The line an inbox shows next to the subject, when it is not the body. */
  preview?: string;
  /** The facts of the event, as label and value. */
  rows: readonly (readonly [string, string])[];
  /** The rows are steps to take: a number and what to do. */
  steps?: boolean;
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
    { preview: p.preview ?? (p.code ? `${p.code} is your code. ${p.body}` : p.body), footer: p.footer },
    h(Eyebrow, { tone: p.tone, icon: p.icon ?? null }, p.product),
    h(Title, { failed: p.failed }, p.title),
    h(Paragraph, null, p.body),
    p.code ? h(Code, null, p.code) : null,
    h(p.steps ? Steps : Details, { rows: p.rows }),
    p.href ? h(Action, { href: p.href }, p.action ?? "Open in Locksmith") : null,
  );
}

export const renderNotificationEmail = (p: NotificationEmailProps): Promise<string> => render(h(NotificationEmail, p));
