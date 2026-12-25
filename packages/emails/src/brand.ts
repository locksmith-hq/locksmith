// The Locksmith email look: the console's logo, font and colours, light and dark, as react-email parts.
// Every Locksmith email uses it: the console's notifications (services/control-plane) and the owner hub's emails, which keep a
// copy of this file and src/logo.ts in the private locksmith-cloud repo (synced by its scripts/email-brand-sync.sh).
// So this file imports nothing but react and @react-email/components.
//
// Email clients take inline styles, which are the light theme. Dark mode is a <style> block for the clients that
// honour prefers-color-scheme (Apple Mail, iOS, Outlook for Mac); the others show light, or invert it themselves.
// The logo is sent inline with the email (cid: images), so it shows with no hosting and no remote-image prompt.
// The logo is the full wordmark with its mark, as on the landing page, on its own white cover, with no header bar
// around it. The cover is part of the picture, and no client recolours a picture, so the logo reads the same in light
// and dark everywhere.
import { Body, Button, Container, Head, Html, Img, Preview, Section, Text } from "@react-email/components";
import { createElement as h, type CSSProperties, type ReactNode } from "react";
import { ICON_SIZE, type IconName, iconPng } from "./icon.js";
import { ICON_SHAPES } from "./icons.generated.js";
import { LOGO } from "./logo.js";

/** The design system's tokens (design-system/ui/styles/tokens.css) that email uses. A test keeps them equal. */
export const brand = {
  light: {
    background: "#f4f4f2",
    card: "#ffffff",
    border: "#e4e2dc",
    foreground: "#1c1b19",
    mutedForeground: "#66625a",
    muted: "#f2f1ed",
    brandText: "#006b65",
    primary: "#1c1b19",
    primaryForeground: "#ffffff",
    brand: "#007a73",
    brandWeak: "rgba(0,122,115,0.14)",
    destructive: "#c8412f",
    destructiveText: "#b4372a",
    destructiveWeak: "#fbefed",
    warning: "#e39b23",
    warningText: "#8f5600",
    warningWeak: "#fdf5e6",
    live: "#23a05c",
    liveText: "#157544",
    liveWeak: "rgba(35,160,92,0.11)",
  },
  dark: {
    background: "#1b1a18",
    card: "#242320",
    border: "rgba(255,244,228,0.08)",
    foreground: "#f1eee8",
    mutedForeground: "#aba69c",
    muted: "rgba(255,244,228,0.06)",
    brandText: "#5fe0d1",
    primary: "#f1eee8",
    primaryForeground: "#1b1a18",
    brand: "#3fd9c8",
    brandWeak: "rgba(63,217,200,0.18)",
    destructive: "#f07c6c",
    destructiveText: "#ff9384",
    destructiveWeak: "rgba(240,124,108,0.1)",
    warning: "#ecb55c",
    warningText: "#f2c272",
    warningWeak: "rgba(236,181,92,0.08)",
    live: "#6fd394",
    liveText: "#7fdca1",
    liveWeak: "rgba(111,211,148,0.14)",
  },
} as const;

/** The console's families, then what a client without web fonts has. */
export const font =
  "'Chakra Petch', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";
export const mono = "'Azeret Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
const FONTS =
  "https://fonts.googleapis.com/css2?family=Azeret+Mono:wght@400;500&family=Chakra+Petch:wght@400;600;700&display=swap";

const c = brand.light;
const d = brand.dark;

/** A message's tone: the colour of its eyebrow, headings, badges, dots and callouts. */
export type Tone = "brand" | "urgent" | "warning" | "good" | "muted";
type Key = keyof typeof c;
// Per tone: text on a card, the solid colour (dots, callout bars), and the weak fill (badges, callouts).
const TONE: Record<Tone, Key> = {
  brand: "brandText",
  urgent: "destructiveText",
  warning: "warningText",
  good: "liveText",
  muted: "mutedForeground",
};
const SOLID: Record<Tone, Key> = {
  brand: "brand",
  urgent: "destructive",
  warning: "warning",
  good: "live",
  muted: "mutedForeground",
};
const WEAK: Record<Tone, Key> = {
  brand: "brandWeak",
  urgent: "destructiveWeak",
  warning: "warningWeak",
  good: "liveWeak",
  muted: "muted",
};
const TONES = Object.keys(TONE) as Tone[];

/** The button in dark mode: white, like the logo's cover. */
export const ACTION_DARK = "#ffffff";

// Light is inline; this block repaints for dark. `!important` beats the inline styles. The logo needs no rule: its
// white cover is part of the picture. In dark the button turns white, to match the logo's cover.
const DARK_CSS = `
:root { color-scheme: light dark; supported-color-schemes: light dark; }
@media (prefers-color-scheme: dark) {
  .ls-body, .ls-body > table > tbody > tr > td { background-color: ${d.background} !important; color: ${d.foreground} !important; }
  .ls-card { background-color: ${d.card} !important; border-color: ${d.border} !important; }
  .ls-fg { color: ${d.foreground} !important; }
  .ls-muted { color: ${d.mutedForeground} !important; }
  .ls-rule { border-color: ${d.border} !important; }
  .ls-well { background-color: ${d.muted} !important; }
  ${TONES.map((t) => `.ls-tone-${t} { color: ${d[TONE[t]]} !important; }`).join("\n  ")}
  ${TONES.map((t) => `.ls-solid-${t} { background-color: ${d[SOLID[t]]} !important; border-color: ${d[SOLID[t]]} !important; }`).join("\n  ")}
  ${TONES.map((t) => `.ls-weak-${t} { background-color: ${d[WEAK[t]]} !important; }`).join("\n  ")}
  .ls-action { background-color: ${ACTION_DARK} !important; color: ${d.primaryForeground} !important; }
  .ls-link { color: ${d.brandText} !important; }
}`;

/** The logo image, sent inline with every email that uses the layout. Give these to the mailer as attachments. */
export interface InlineImage {
  filename: string;
  contentType: "image/png";
  /** Base64. */
  content: string;
  /** What the HTML names as `cid:<contentId>`. */
  contentId: string;
}
export const LOGO_IMAGES: readonly InlineImage[] = [
  { filename: "locksmith.png", contentType: "image/png", content: LOGO.png, contentId: "locksmith-logo" },
];

export interface LayoutProps {
  /** The line an inbox shows next to the subject. */
  preview: string;
  /** Why the person gets this email, and where to change it. */
  footer: ReactNode;
  children?: ReactNode;
}

/** A long name with no spaces (a host, a secret) breaks instead of widening the email past a phone's screen. */
const wrap: CSSProperties = { overflowWrap: "anywhere", wordBreak: "break-word" };

export function Layout({ preview, footer, children }: LayoutProps) {
  return h(
    Html,
    { lang: "en" },
    h(
      Head,
      null,
      h("meta", { name: "color-scheme", content: "light dark" }),
      h("meta", { name: "supported-color-schemes", content: "light dark" }),
      h("link", { rel: "stylesheet", href: FONTS }),
      h("style", { dangerouslySetInnerHTML: { __html: DARK_CSS } }),
    ),
    h(Preview, null, preview),
    h(
      Body,
      {
        className: "ls-body",
        style: { margin: 0, padding: "32px 0", backgroundColor: c.background, fontFamily: font, color: c.foreground },
      },
      h(
        Container,
        { style: { maxWidth: 560, margin: "0 auto", padding: "0 16px" } },
        h(
          Section,
          { style: { padding: "0 0 12px" } },
          // Only the wordmark on its white cover: no bar, so nothing around it can be recoloured.
          h(Img, {
            src: "cid:locksmith-logo",
            width: LOGO.width,
            height: LOGO.height,
            alt: "Locksmith",
            style: { display: "block", border: 0 },
          }),
        ),
        h(
          Section,
          {
            className: "ls-card",
            style: {
              backgroundColor: c.card,
              border: `1px solid ${c.border}`,
              borderRadius: 6,
              padding: "24px 24px 26px",
              ...wrap,
            },
          },
          children,
        ),
        h(
          Text,
          {
            className: "ls-muted",
            style: { margin: "14px 0 0", padding: "0 2px", fontSize: 12, lineHeight: "18px", color: c.mutedForeground },
          },
          footer,
        ),
      ),
    ),
  );
}

/**
 * A tone's colour for an icon. No client recolours a picture for dark mode, so it is a shade between the tone's light
 * and dark text colours that reads on both cards.
 */
export function iconColour(tone: Tone): string {
  const [light, dark] = [c[TONE[tone]], d[TONE[tone]]].map((hex) =>
    [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)),
  );
  const mixed = light!.map((v, i) => Math.round(v * 0.55 + dark![i]! * 0.45));
  return `#${mixed.map((v) => v.toString(16).padStart(2, "0")).join("")}`;
}

/** The PNG of an icon in a tone's colour. An email that shows the icon has to send it. */
export const iconImage = (icon: IconName, tone: Tone): InlineImage => ({
  filename: `${icon}-${tone}.png`,
  contentType: "image/png",
  content: iconPng(icon, iconColour(tone)),
  contentId: `locksmith-${icon}-${tone}`,
});

/** The pictures an email's HTML names, for a sender to put beside it: the logo and the icons it shows. */
export const imagesIn = (html: string): InlineImage[] => [
  ...LOGO_IMAGES,
  ...(Object.keys(ICON_SHAPES) as IconName[]).flatMap((icon) =>
    TONES.filter((tone) => html.includes(`"cid:locksmith-${icon}-${tone}"`)).map((tone) => iconImage(icon, tone)),
  ),
];

const iconImg = (icon: IconName, tone: Tone, size = ICON_SIZE) =>
  h(Img, {
    src: `cid:locksmith-${icon}-${tone}`,
    width: size,
    height: size,
    alt: "",
    // Without this React asks for the picture in the head as well, which means nothing in an email.
    fetchPriority: "low",
    style: { display: "inline-block", verticalAlign: "-3px", marginRight: size === ICON_SIZE ? 6 : 8 },
  });

/** The small line over a title: what kind of message this is. */
export function Eyebrow({
  tone = "brand",
  icon = null,
  children,
}: {
  tone?: Tone | undefined;
  /** A small picture before the words, sent inline as `cid:locksmith-<icon>-<tone>`. */
  icon?: IconName | null | undefined;
  children?: ReactNode;
}) {
  return h(
    Text,
    {
      className: `ls-tone-${tone}`,
      style: {
        margin: 0,
        fontFamily: mono,
        fontSize: 11,
        lineHeight: "16px",
        fontWeight: 500,
        letterSpacing: "0.08em",
        textTransform: "uppercase",
        color: c[TONE[tone]],
      },
    },
    icon ? iconImg(icon, tone) : null,
    children,
  );
}

export function Title({
  failed = false,
  children,
}: {
  /** Puts a red warning sign before the title: something is broken and stays so until someone acts. */
  failed?: boolean | undefined;
  children?: ReactNode;
}) {
  return h(
    Text,
    {
      className: "ls-fg",
      style: {
        margin: "8px 0 0",
        fontSize: 20,
        lineHeight: "28px",
        fontWeight: 700,
        letterSpacing: "-0.01em",
        color: c.foreground,
      },
    },
    failed ? iconImg("alert", "urgent", 20) : null,
    children,
  );
}

export function Paragraph({
  children,
  muted = false,
  style,
}: {
  children?: ReactNode;
  muted?: boolean;
  style?: CSSProperties;
}) {
  return h(
    Text,
    {
      className: muted ? "ls-muted" : "ls-fg",
      style: {
        margin: "10px 0 0",
        fontSize: 14,
        lineHeight: "22px",
        color: muted ? c.mutedForeground : c.foreground,
        ...style,
      },
    },
    children,
  );
}

/** A heading inside the card, for a list that follows. */
export function Heading({ tone = "muted", children }: { tone?: Tone; children?: ReactNode }) {
  return h(
    Text,
    {
      className: `ls-tone-${tone}`,
      style: {
        margin: "22px 0 6px",
        fontFamily: mono,
        fontSize: 11,
        lineHeight: "16px",
        fontWeight: 500,
        letterSpacing: "0.08em",
        textTransform: "uppercase",
        color: c[TONE[tone]],
      },
    },
    children,
  );
}

/** A text link in the brand colour. */
export function linkStyle(strong = false): { className: string; style: CSSProperties } {
  return {
    className: "ls-link",
    style: { color: c.brandText, textDecoration: "none", fontWeight: strong ? 600 : 400 },
  };
}

/** A code to type in or copy: large, on its own, and selected whole by one click. Its spacing is not part of the text. */
export function Code({ children }: { children: string }) {
  return h(
    Section,
    {
      className: "ls-well",
      style: { marginTop: 20, backgroundColor: c.muted, borderRadius: 6, padding: "20px 12px", textAlign: "center" },
    },
    h(
      Text,
      {
        className: "ls-fg",
        style: {
          margin: 0,
          // The space after the last digit, so the code stays centred.
          paddingLeft: "0.22em",
          fontFamily: mono,
          fontSize: 36,
          lineHeight: "44px",
          fontWeight: 500,
          letterSpacing: "0.22em",
          whiteSpace: "nowrap",
          userSelect: "all",
          color: c.foreground,
        },
      },
      children,
    ),
  );
}

/** The one button of an email: the console's primary button. */
export function Action({ href, children }: { href: string; children?: ReactNode }) {
  return h(
    Section,
    { style: { marginTop: 22 } },
    h(
      Button,
      {
        href,
        className: "ls-action",
        style: {
          backgroundColor: c.primary,
          color: c.primaryForeground,
          fontFamily: font,
          fontSize: 14,
          lineHeight: "20px",
          fontWeight: 600,
          textDecoration: "none",
          borderRadius: 5,
          padding: "10px 18px",
        },
      },
      children,
    ),
  );
}

// ---------- Structured parts: stats, callouts, lists, details. Tables, because that is what every client lays out.

const table = (style: CSSProperties, ...rows: ReactNode[]) =>
  h(
    "table",
    {
      role: "presentation",
      width: "100%",
      cellPadding: 0,
      cellSpacing: 0,
      border: 0,
      style: { borderCollapse: "separate", ...style },
    },
    h("tbody", null, ...rows),
  );

const label: CSSProperties = {
  fontFamily: mono,
  fontSize: 10,
  lineHeight: "14px",
  fontWeight: 500,
  letterSpacing: "0.08em",
  textTransform: "uppercase",
};

/** A small tag in a tone: a kind, a state, a count. */
export function Badge({
  tone = "muted",
  icon = null,
  children,
}: {
  tone?: Tone | undefined;
  /** A small picture before the words, sent inline as an eyebrow's is. */
  icon?: IconName | null | undefined;
  children?: ReactNode;
}) {
  return h(
    "span",
    {
      className: `ls-tone-${tone} ls-weak-${tone}`,
      style: {
        ...label,
        display: "inline-block",
        padding: "2px 6px",
        borderRadius: 3,
        whiteSpace: "nowrap",
        color: c[TONE[tone]],
        backgroundColor: c[WEAK[tone]],
      },
    },
    icon ? iconImg(icon, tone) : null,
    children,
  );
}

export interface Stat {
  value: ReactNode;
  label: string;
  /** Colours the number; leave it out for plain text. */
  tone?: Tone | undefined;
}

/** A row of two to four numbers, each in its own tile: the first thing a summary says. */
export function Stats({ items }: { items: readonly Stat[] }) {
  const w = `${Math.floor(100 / Math.max(items.length, 1))}%`;
  return table(
    { marginTop: 18 },
    h(
      "tr",
      null,
      ...items.map((s, i) =>
        h(
          "td",
          { key: i, width: w, style: { width: w, verticalAlign: "top", paddingLeft: i ? 8 : 0 } },
          h(
            "div",
            {
              className: "ls-well ls-rule",
              style: {
                backgroundColor: c.muted,
                border: `1px solid ${c.border}`,
                borderRadius: 5,
                padding: "12px 14px 11px",
              },
            },
            h(
              "div",
              {
                className: s.tone ? `ls-tone-${s.tone}` : "ls-fg",
                style: {
                  fontSize: 26,
                  lineHeight: "30px",
                  fontWeight: 700,
                  letterSpacing: "-0.02em",
                  color: s.tone ? c[TONE[s.tone]] : c.foreground,
                },
              },
              s.value,
            ),
            h("div", { className: "ls-muted", style: { ...label, marginTop: 4, color: c.mutedForeground } }, s.label),
          ),
        ),
      ),
    ),
  );
}

/** A boxed message in a tone, with a bar on its left: something to look at before the rest. */
export function Callout({ tone = "brand", title, children }: { tone?: Tone; title: ReactNode; children?: ReactNode }) {
  return table(
    { marginTop: 18 },
    h(
      "tr",
      null,
      h(
        "td",
        {
          className: `ls-weak-${tone}`,
          style: {
            backgroundColor: c[WEAK[tone]],
            borderLeft: `3px solid ${c[SOLID[tone]]}`,
            borderRadius: 5,
            padding: "12px 14px",
          },
        },
        h(
          "div",
          {
            className: `ls-tone-${tone}`,
            style: { fontSize: 14, lineHeight: "20px", fontWeight: 600, color: c[TONE[tone]] },
          },
          title,
        ),
        children
          ? h(
              "div",
              { className: "ls-fg", style: { marginTop: 4, fontSize: 13, lineHeight: "20px", color: c.foreground } },
              children,
            )
          : null,
      ),
    ),
  );
}

/** The heading of a part of the card, with an optional count on the right and a hairline under it. */
export function SectionHeader({
  tone = "muted",
  count,
  children,
}: {
  tone?: Tone;
  count?: number;
  children?: ReactNode;
}) {
  return table(
    { marginTop: 28 },
    h(
      "tr",
      null,
      h(
        "td",
        {
          className: `ls-tone-${tone} ls-rule`,
          style: {
            ...label,
            fontSize: 11,
            paddingBottom: 8,
            borderBottom: `1px solid ${c.border}`,
            color: c[TONE[tone]],
          },
        },
        children,
      ),
      h(
        "td",
        {
          className: "ls-muted ls-rule",
          align: "right",
          style: {
            ...label,
            fontSize: 11,
            paddingBottom: 8,
            borderBottom: `1px solid ${c.border}`,
            color: c.mutedForeground,
          },
        },
        count === undefined ? "" : String(count),
      ),
    ),
  );
}

export interface ListItem {
  title: ReactNode;
  /** Makes the title a link. */
  href?: string | undefined;
  /** A second, muted line. */
  meta?: ReactNode;
  /** The colour of the dot before the title. */
  tone?: Tone | undefined;
  /** A tag on the right, for example the kind. */
  badge?: { text: string; tone?: Tone | undefined; icon?: IconName | undefined } | undefined;
}

/** Rows with a dot, a tag, a title (a link when it has one) and a muted second line, split by hairlines. */
export function List({ items }: { items: readonly ListItem[] }) {
  return table(
    {},
    ...items.map((it, i) => {
      const line = i ? { borderTop: `1px solid ${c.border}` } : {};
      const rule = i ? "ls-rule" : undefined;
      const tone = it.tone ?? "muted";
      // The tag sits over the title, so a long title keeps the whole width on a phone; the dot lines up with the title.
      const tag = it.badge ? 22 : 0;
      return h(
        "tr",
        { key: i },
        h(
          "td",
          {
            className: rule,
            width: 18,
            style: { ...line, width: 18, verticalAlign: "top", padding: `${18 + tag}px 0 0` },
          },
          h("div", {
            className: `ls-solid-${tone}`,
            style: {
              width: 8,
              height: 8,
              borderRadius: 4,
              backgroundColor: c[SOLID[tone]],
              fontSize: 0,
              lineHeight: 0,
            },
          }),
        ),
        h(
          "td",
          { className: rule, style: { ...line, verticalAlign: "top", padding: "12px 0" } },
          it.badge
            ? h(
                "div",
                { style: { marginBottom: 4, lineHeight: "18px" } },
                h(Badge, { tone: it.badge.tone, icon: it.badge.icon }, it.badge.text),
              )
            : null,
          h(
            "div",
            { style: { fontSize: 14, lineHeight: "20px", fontWeight: 600 } },
            it.href
              ? h("a", { href: it.href, ...linkStyle(true) }, it.title)
              : h("span", { className: "ls-fg", style: { color: c.foreground } }, it.title),
          ),
          it.meta
            ? h(
                "div",
                {
                  className: "ls-muted",
                  style: { marginTop: 2, fontSize: 13, lineHeight: "19px", color: c.mutedForeground },
                },
                it.meta,
              )
            : null,
        ),
      );
    }),
  );
}

/** Label and value pairs, for the facts of one event: where, who, when. */
export function Details({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  return table(
    { marginTop: 18 },
    ...rows.map(([k, v], i) => {
      const line = { borderTop: `1px solid ${c.border}` };
      return h(
        "tr",
        { key: i },
        h(
          "td",
          {
            className: "ls-muted ls-rule",
            width: 110,
            style: {
              ...line,
              ...label,
              width: 110,
              verticalAlign: "top",
              padding: "9px 12px 9px 0",
              color: c.mutedForeground,
            },
          },
          k,
        ),
        h(
          "td",
          {
            className: "ls-fg ls-rule",
            style: {
              ...line,
              verticalAlign: "top",
              padding: "7px 0",
              fontSize: 13,
              lineHeight: "20px",
              color: c.foreground,
            },
          },
          v,
        ),
      );
    }),
  );
}

/** What to do first, second and third: the text sits right beside its number. */
export function Steps({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  const line = { borderTop: `1px solid ${c.border}`, verticalAlign: "top", fontSize: 14, lineHeight: "22px" } as const;
  return table(
    { marginTop: 18 },
    ...rows.map(([number, text], i) =>
      h(
        "tr",
        { key: i },
        h(
          "td",
          {
            className: "ls-tone-brand ls-rule",
            width: 24,
            style: { ...line, width: 24, padding: "9px 0", fontWeight: 700, color: c.brandText },
          },
          number,
        ),
        h("td", { className: "ls-fg ls-rule", style: { ...line, padding: "9px 0", color: c.foreground } }, text),
      ),
    ),
  );
}

/** A quieter link under a list, for example "4 more in the hub". */
export function MoreLink({ href, children }: { href: string; children?: ReactNode }) {
  return h(
    Text,
    { style: { margin: "10px 0 0", fontSize: 13, lineHeight: "20px" } },
    h("a", { href, ...linkStyle(true) }, children, " →"),
  );
}
