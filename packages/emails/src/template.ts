// Turns the notification email (src/notification.ts) into a template the Rust API fills in, so the API sends the
// react-email design without running Node. `buildTemplate` renders the component once per tone with placeholders
// and cuts the result into parts; `buildSamples` renders real emails with react-email, and the API's tests check
// that filling the template gives exactly those. scripts/templates.ts writes both files.
import { iconImage, LOGO_IMAGES } from "./brand.js";
import { type IconName, SECTION_ICONS } from "./icon.js";
import { NOTIFICATION_TONES, renderNotificationEmail, type NotificationEmailProps } from "./notification.js";

/** Placeholders the API replaces. Plain ASCII, so HTML escaping leaves them as they are. */
export const SLOT = {
  product: "@@LS_PRODUCT@@",
  /** The eyebrow's picture, right before the product: empty, or `icon` with the picture's name in it. */
  icon: "@@LS_ICON@@",
  /** Which picture, inside `icon`: `locksmith-<icon>-<tone>`. */
  iconId: "@@LS_ICON_ID@@",
  /** The warning sign before the title: empty, or the template's `failed`. */
  failed: "@@LS_FAILED@@",
  title: "@@LS_TITLE@@",
  body: "@@LS_BODY@@",
  preview: "@@LS_PREVIEW@@",
  /** The invisible padding react-email puts after a short preview line. */
  previewPad: "@@LS_PREVIEW_PAD@@",
  /** The one-time code's block, after the body: empty, or `code` with the code in it. */
  code: "@@LS_CODE@@",
  codeValue: "@@LS_CODE_VALUE@@",
  label: "@@LS_LABEL@@",
  value: "@@LS_VALUE@@",
  href: "@@LS_HREF@@",
  action: "@@LS_ACTION@@",
  footer: "@@LS_FOOTER@@",
} as const;

/** react-email's `Preview` cuts the line at this many characters and pads a shorter one up to it. */
const PREVIEW_MAX = 150;

interface ToneTemplate {
  /** Everything before the first details row. */
  head: string;
  /** The one-time code's block. */
  code: string;
  /** One details row. */
  row: string;
  /** One numbered step, in place of a details row. */
  step: string;
  /** Between the last row and the button. */
  middle: string;
  /** The button; left out when there is no link. */
  action: string;
  /** Everything after the button. */
  tail: string;
  /** The picture before the product. */
  icon: string;
  /** Per icon, its PNG in this tone, in base64. */
  icons: Record<string, string>;
}

export interface EmailTemplate {
  note: string;
  preview: { max: number; pad_open: string; pad_unit: string; pad_close: string };
  /** The warning sign before the title of an email about something broken, always in the urgent tone. */
  failed: string;
  /** The icon of each product. */
  sections: Record<string, string>;
  tones: Record<string, ToneTemplate>;
  inline: { filename: string; content_type: string; content: string; content_id: string }[];
}

const fail = (what: string): never => {
  throw new Error(`email template: ${what}. react-email's markup changed: update src/template.ts`);
};

/** Cuts `whole` where `part` is, once. */
function around(whole: string, part: string): [string, string] {
  const at = whole.indexOf(part);
  if (at < 0 || whole.indexOf(part, at + 1) >= 0) fail(`expected one "${part.slice(0, 40)}"`);
  return [whole.slice(0, at), whole.slice(at + part.length)];
}

export async function buildTemplate(): Promise<EmailTemplate> {
  const tones: Record<string, ToneTemplate> = {};
  let preview: EmailTemplate["preview"] | undefined;
  let failed = "";
  for (const tone of NOTIFICATION_TONES) {
    const base: NotificationEmailProps = {
      workspace: "",
      // The icon is drawn right before the product, so its slot goes there.
      product: SLOT.icon + SLOT.product,
      tone,
      title: SLOT.failed + SLOT.title,
      // The body is drawn twice, as the paragraph and as the preview line: told apart by rendering it as the
      // preview's placeholder and renaming the paragraph's copy below.
      body: SLOT.preview,
      rows: [[SLOT.label, SLOT.value]],
      href: SLOT.href,
      action: SLOT.action,
      footer: SLOT.footer,
    };
    const one = await renderNotificationEmail(base);
    const two = await renderNotificationEmail({ ...base, rows: [...base.rows, ["@@LS_L2@@", "@@LS_V2@@"]] });
    const bare = await renderNotificationEmail({ ...base, href: null });

    // The second row is what `two` has and `one` does not.
    const start = two.lastIndexOf("<tr", two.indexOf("@@LS_L2@@"));
    const second = two.slice(start, start + two.length - one.length);
    if (two.slice(0, start) + two.slice(start + second.length) !== one) fail("the details rows are not contiguous");
    const row = second.replace("@@LS_L2@@", SLOT.label).replace("@@LS_V2@@", SLOT.value);
    const [beforeRow, afterRow] = around(one, row);

    // A step takes a details row's place, and nothing else changes.
    const stepped = await renderNotificationEmail({ ...base, steps: true });
    const step = stepped.slice(beforeRow.length, stepped.length - afterRow.length);
    if (beforeRow + step + afterRow !== stepped || !step.startsWith("<tr") || !step.endsWith("</tr>"))
      fail("a step is not one row");

    // The button is what `one` has and `bare` does not.
    let at = 0;
    while (at < bare.length && one[at] === bare[at]) at += 1;
    const action = one.slice(at, at + one.length - bare.length);
    if (
      one.slice(0, at) + one.slice(at + action.length) !== bare ||
      !action.includes(SLOT.href) ||
      !action.includes(SLOT.action)
    )
      fail("the button is not one piece");
    const [middle, tail] = around(afterRow, action);

    // The preview line comes first; the paragraph's copy of the body is the second occurrence.
    const first = beforeRow.indexOf(SLOT.preview);
    const [open, close] = ["<div>", "</div>"];
    const padStart = first + SLOT.preview.length;
    const padEnd = beforeRow.indexOf(close, padStart);
    if (first < 0 || !beforeRow.startsWith(open, padStart) || padEnd < 0) fail("the preview padding moved");
    const pad = beforeRow.slice(padStart + open.length, padEnd);
    const count = PREVIEW_MAX - SLOT.preview.length;
    const unit = pad.slice(0, pad.length / count);
    if (unit.length === 0 || unit.repeat(count) !== pad) fail("the preview padding is not a repeated unit");
    const rest = beforeRow.slice(padEnd + close.length);
    const [toBody, fromBody] = around(rest, SLOT.preview);

    // The code's block is what an email with a code has and `one` does not.
    const coded = await renderNotificationEmail({ ...base, code: SLOT.codeValue, preview: SLOT.preview });
    let codeAt = 0;
    while (codeAt < one.length && one[codeAt] === coded[codeAt]) codeAt += 1;
    const code = coded.slice(codeAt, codeAt + coded.length - one.length);
    // Where that is in `fromBody`, which ends where the first row starts.
    const inBody = codeAt - (beforeRow.length - fromBody.length);
    if (
      coded.slice(0, codeAt) + coded.slice(codeAt + code.length) !== one ||
      code.split(SLOT.codeValue).length !== 2 ||
      inBody < 0 ||
      inBody > fromBody.length
    )
      fail("the code is not one piece after the body");
    const afterBody = fromBody.slice(0, inBody) + SLOT.code + fromBody.slice(inBody);
    const head = beforeRow.slice(0, padStart) + SLOT.previewPad + toBody + SLOT.body + afterBody;

    preview ??= { max: PREVIEW_MAX, pad_open: open, pad_unit: unit, pad_close: close };
    if (preview.pad_unit !== unit) fail("the preview padding differs between tones");
    // The icon's picture is what an email with an icon has right before the product.
    const plain = await renderNotificationEmail({ ...base, product: "P" });
    const drawn = await renderNotificationEmail({ ...base, product: "P", icon: "shield" });
    const [beforeP, afterP] = around(plain, ">P<");
    const iconAt = beforeP.length + 1;
    const icon = drawn.slice(iconAt, iconAt + drawn.length - plain.length);
    if (plain.slice(0, iconAt) + icon + `P<${afterP}` !== drawn) fail("the icon is not one piece before the product");
    if (tone === "urgent") {
      const quiet = await renderNotificationEmail({ ...base, title: "T" });
      const loud = await renderNotificationEmail({ ...base, title: "T", failed: true });
      const markAt = around(quiet, ">T<")[0].length + 1;
      failed = loud.slice(markAt, markAt + loud.length - quiet.length);
      if (
        quiet.slice(0, markAt) + failed + quiet.slice(markAt) !== loud ||
        !failed.includes("cid:locksmith-alert-urgent")
      )
        fail("the warning sign is not one piece before the title");
    }
    const [beforeId, afterId] = around(icon, iconImage("shield", tone).contentId);
    const icons = Object.fromEntries(
      [...new Set<IconName>([...Object.values(SECTION_ICONS), "alert"])].map((i) => [i, iconImage(i, tone).content]),
    );
    tones[tone] = { head, code, row, step, middle, action, tail, icon: beforeId + SLOT.iconId + afterId, icons };
  }
  return {
    note: "Generated by packages/emails (npm run templates -w @locksmith/emails) from src/notification.ts: do not edit by hand.",
    preview: preview!,
    failed,
    sections: SECTION_ICONS,
    tones,
    inline: LOGO_IMAGES.map((i) => ({
      filename: i.filename,
      content_type: i.contentType,
      content: i.content,
      content_id: i.contentId,
    })),
  };
}

export interface EmailSample {
  input: NotificationEmailProps;
  html: string;
}

const FOOTER = "You get this email because you own this workspace in Locksmith.";
/** Inputs that cover every part: each tone, with and without a button or a code, up to 4 rows, escaping, long preview lines. */
const SAMPLES: NotificationEmailProps[] = [
  {
    workspace: "Acme",
    product: "Agent Gateway",
    icon: "relay",
    tone: "urgent",
    title: "All agents are paused",
    body: "dana@acme.test paused every agent in this workspace.",
    rows: [
      ["Workspace", "Acme"],
      ["By", "dana@acme.test"],
      ["When", "Thu, 03 Dec 2026 10:00:00 GMT"],
    ],
    href: "https://console.example.test/#/access/agents",
    footer: FOOTER,
  },
  {
    workspace: `Tom & Jerry's <b>"lab"</b>`,
    product: "Agent Gateway",
    icon: "relay",
    tone: "warning",
    title: `A session of <script>alert('x')</script> was revoked`,
    body: `o'neil+tag@acme.test ended one live session of <script>alert('x')</script> & "more". ${"Long ".repeat(40)}`,
    rows: [
      ["Workspace", `Tom & Jerry's <b>"lab"</b>`],
      ["By", "o'neil+tag@acme.test"],
      ["Agent", `<script>alert('x')</script>`],
      ["When", "Thu, 03 Dec 2026 10:00:00 GMT"],
    ],
    href: "https://console.example.test/#/access/sessions?a=1&b='2'",
    action: `Review the "request"`,
    footer: FOOTER,
  },
  {
    workspace: "Ünïcödé 工作区 🔐",
    product: "Organization",
    tone: "brand",
    title: "Email alerts work",
    // Exactly at, and one under, react-email's preview length are both covered by the two samples below.
    body: "é".repeat(150),
    rows: [
      ["Workspace", "Ünïcödé 工作区 🔐"],
      ["When", "Thu, 03 Dec 2026 10:00:00 GMT"],
    ],
    href: null,
    footer: FOOTER,
  },
  {
    workspace: "@@LS_TITLE@@",
    product: "Security",
    icon: "shield",
    tone: "urgent",
    title: "A decoy was used",
    failed: true,
    body: "x".repeat(149),
    rows: [
      ["Workspace", "@@LS_TITLE@@"],
      ["Secret", "@@LS_VALUE@@ @@LS_BODY@@"],
      ["When", "Thu, 03 Dec 2026 10:00:00 GMT"],
    ],
    href: null,
    footer: FOOTER,
  },
  {
    workspace: "Your account",
    product: "Security code",
    icon: "shield",
    tone: "brand",
    title: "Your Locksmith code",
    body: "Enter this code in Locksmith.",
    code: "042917",
    rows: [],
    href: null,
    footer: FOOTER,
  },
  {
    workspace: "Your account",
    product: "Welcome",
    icon: "invite",
    tone: "brand",
    title: "Your Locksmith account is ready",
    body: "Three steps get your first agent working.",
    rows: [
      ["1", "Create a project & add a secret"],
      ["2", "Connect your agent"],
    ],
    steps: true,
    href: "https://console.example.test/#/",
    action: "Open Locksmith",
    footer: FOOTER,
  },
];

export async function buildSamples(): Promise<EmailSample[]> {
  return Promise.all(SAMPLES.map(async (input) => ({ input, html: await renderNotificationEmail(input) })));
}

/** The two generated files, as the script writes them. */
export const TEMPLATE_FILE = "services/control-plane/src/notify/email_template.json";
export const SAMPLES_FILE = "services/control-plane/src/notify/email_samples.json";
export const fileText = (v: unknown): string => `${JSON.stringify(v, null, 1)}\n`;
