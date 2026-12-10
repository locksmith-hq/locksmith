// The Locksmith email look: the console's logo, font and colours, light and dark, as react-email parts.
// Every Locksmith email uses it: the console's notifications (services/control-plane) and the owner hub's emails, which keep a
// copy of this file and src/logo.ts in the private locksmith-cloud repo (synced by its scripts/email-brand-sync.sh).
// So this file imports nothing but react and @react-email/components.
//
// Email clients take inline styles, which are the light theme. Dark mode is a <style> block for the clients that
// honour prefers-color-scheme (Apple Mail, iOS, Outlook for Mac); the others show light, or invert it themselves.
// The logo is sent inline with the email (cid: images), so it shows with no hosting and no remote-image prompt.
// Clients that say they are dark (the block below, Outlook.com) get the light-on-dark logo. The Gmail apps darken the
// HTML but never the images and never say so, so Gmail (found by `u + .body`) gets the one-colour mono logo with
// mix-blend-mode: difference instead: near-black on the light page, white on the dark one Gmail paints, no plate.
// Elsewhere the light logo carries a plate in the page colour, for the other clients that invert the HTML only.
import { Body, Button, Container, Head, Html, Img, Preview, Section, Text } from "@react-email/components";
import { createElement as h, type CSSProperties, type ReactNode } from "react";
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

// Light is inline; this block repaints for dark. `!important` beats the inline styles. Outlook.com and the Outlook
// apps darken the email themselves and mark it with [data-ogsc]: there only the logo is swapped.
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
  .ls-action { background-color: ${d.primary} !important; color: ${d.primaryForeground} !important; }
  .ls-link { color: ${d.brandText} !important; }
  .ls-logo-light { display: none !important; }
  .ls-logo-dark { display: block !important; max-height: none !important; overflow: visible !important; }
}
[data-ogsc] .ls-logo-light { display: none !important; }
[data-ogsc] .ls-logo-dark { display: block !important; max-height: none !important; overflow: visible !important; }
u + .body .ls-logo-light { display: none !important; }
u + .body .ls-logo-mono { display: block !important; max-height: none !important; overflow: visible !important; }
u + .body div.ls-logo-mono { background-color: ${c.background} !important; isolation: isolate; }
u + .body img.ls-logo-mono { mix-blend-mode: difference; }`;

/** The logo images, sent inline with every email that uses the layout. Give these to the mailer as attachments. */
export interface InlineImage {
  filename: string;
  contentType: "image/png";
  /** Base64. */
  content: string;
  /** What the HTML names as `cid:<contentId>`. */
  contentId: string;
}
export const LOGO_IMAGES: readonly InlineImage[] = (["light", "dark", "mono"] as const).map((t) => ({
  filename: `locksmith-${t}.png`,
  contentType: "image/png",
  content: LOGO[t].png,
  contentId: `locksmith-logo-${t}`,
}));

export interface LayoutProps {
  /** The line an inbox shows next to the subject. */
  preview: string;
  /** A short tag beside the logo, for example a workspace name or "SaaS Management". */
  tag?: string | undefined;
  /** Why the person gets this email, and where to change it. */
  footer: ReactNode;
  children?: ReactNode;
}

const logo = (t: "light" | "dark" | "mono", style: CSSProperties) =>
  h(Img, {
    src: `cid:locksmith-logo-${t}`,
    width: LOGO[t].width,
    height: LOGO[t].height,
    alt: "Locksmith",
    className: `ls-logo-${t}`,
    style: { display: "block", border: 0, ...style },
  });

export function Layout({ preview, tag, footer, children }: LayoutProps) {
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
        // `body` is what Gmail keeps on the div it puts in place of <body>, after a <u>: see the mono logo.
        className: "ls-body body",
        style: { margin: 0, padding: "32px 0", backgroundColor: c.background, fontFamily: font, color: c.foreground },
      },
      h(
        Container,
        { style: { maxWidth: 560, margin: "0 auto", padding: "0 16px" } },
        h(
          Section,
          // The plate around the light logo lines up with the card's edge.
          { style: { padding: "0 0 12px" } },
          logo("light", {}),
          // Hidden unless the dark block shows it; mso-hide keeps Outlook for Windows from drawing both.
          h(
            "div",
            {
              className: "ls-logo-dark",
              style: { display: "none", maxHeight: 0, overflow: "hidden", msoHide: "all" } as CSSProperties,
            },
            logo("dark", {}),
          ),
          // Gmail only (the `u + .body` rule): white pixels the blend turns into the opposite of the page. The wrapper
          // paints the page colour (which Gmail darkens with the rest) and isolates, so the blend never reaches past it.
          h(
            "div",
            {
              className: "ls-logo-mono",
              style: { display: "none", maxHeight: 0, overflow: "hidden", msoHide: "all" } as CSSProperties,
            },
            logo("mono", {}),
          ),
          tag
            ? h(
                Text,
                {
                  className: "ls-muted",
                  style: {
                    margin: "10px 0 0",
                    fontFamily: mono,
                    fontSize: 11,
                    lineHeight: "16px",
                    letterSpacing: "0.08em",
                    textTransform: "uppercase",
                    color: c.mutedForeground,
                  },
                },
                tag,
              )
            : null,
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

/** The small line over a title: what kind of message this is. */
export function Eyebrow({ tone = "brand", children }: { tone?: Tone | undefined; children?: ReactNode }) {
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
    children,
  );
}

export function Title({ children }: { children?: ReactNode }) {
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
export function Badge({ tone = "muted", children }: { tone?: Tone | undefined; children?: ReactNode }) {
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
  badge?: { text: string; tone?: Tone | undefined } | undefined;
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
                h(Badge, { tone: it.badge.tone }, it.badge.text),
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

/** A quieter link under a list, for example "4 more in the hub". */
export function MoreLink({ href, children }: { href: string; children?: ReactNode }) {
  return h(
    Text,
    { style: { margin: "10px 0 0", fontSize: 13, lineHeight: "20px" } },
    h("a", { href, ...linkStyle(true) }, children, " →"),
  );
}
