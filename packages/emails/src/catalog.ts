// Every email the API sends, as `services/control-plane/src/notify/catalog.rs` lists them in email_catalog.json,
// rendered to look at: the browser checks (tests/playwright/ui/emails) and the local preview (`just emails`).
import { readFileSync } from "node:fs";
import { LOGO_IMAGES, shieldImage } from "./brand.js";
import { NOTIFICATION_TONES, renderNotificationEmail, type NotificationEmailProps } from "./notification.js";

const CATALOG_FILE = "services/control-plane/src/notify/email_catalog.json";

/** One wording of an email. */
export interface CatalogVariant extends NotificationEmailProps {
  /** What tells this wording from the email's others. */
  when: string;
  subject: string;
}

/** A wording drawn by another template: a private build's own emails, in a catalog of its own. */
export interface DrawnVariant {
  when: string;
  subject: string;
  /** Words the email shows, to know it is there. */
  title: string;
  html: string;
}

export interface CatalogEntry {
  id: string;
  group: string;
  name: string;
  /** Who gets it. */
  to: string;
  /** `on` or `off` until an owner changes it; `always` cannot be turned off. */
  sent: "on" | "off" | "always";
  variants: (CatalogVariant | DrawnVariant)[];
}

export const readCatalog = (file: string | URL = new URL(`../../../${CATALOG_FILE}`, import.meta.url)) =>
  JSON.parse(readFileSync(file, "utf8")) as CatalogEntry[];

const images = new Map(
  [...LOGO_IMAGES, ...NOTIFICATION_TONES.map(shieldImage)].map((i) => [
    `cid:${i.contentId}`,
    `data:${i.contentType};base64,${i.content}`,
  ]),
);

/** An email's HTML with the pictures sent beside it put into it, so a browser shows what a mail client does. */
export const withPictures = (html: string) => html.replace(/cid:[\w-]+/g, (cid) => images.get(cid) ?? cid);

export const renderVariant = async (v: CatalogVariant | DrawnVariant) =>
  withPictures("html" in v ? v.html : await renderNotificationEmail(v));
