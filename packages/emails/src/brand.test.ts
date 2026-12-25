import { readFileSync } from "node:fs";
import { render } from "@react-email/components";
import { createElement as h } from "react";
import { describe, expect, it } from "vitest";
import { ACTION_DARK, Action, Eyebrow, LOGO_IMAGES, Layout, Paragraph, Steps, Title, brand } from "./brand.js";

const tokens = readFileSync(new URL("../../../design-system/ui/styles/tokens.css", import.meta.url), "utf8");
// The first block is light (`:root, [data-theme]`), the `:root[data-theme="dark"]` block is dark.
const block = (start: string) => {
  const at = tokens.indexOf(start);
  if (at < 0) throw new Error(`tokens.css has no block starting "${start}"`);
  return tokens.slice(at, tokens.indexOf("}", at));
};
const css = (from: string, name: string) => new RegExp(`--${name}:\\s*([^;]+);`).exec(from)?.[1]?.trim();
const kebab = (k: string) => k.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);

describe("brand", () => {
  it("uses the design system's colours, light and dark", () => {
    const light = block(":root, [data-theme] {");
    const dark = block(':root[data-theme="dark"]');
    for (const [k, v] of Object.entries(brand.light)) expect([k, css(light, kebab(k))]).toEqual([k, v]);
    for (const [k, v] of Object.entries(brand.dark)) expect([k, css(dark, kebab(k))]).toEqual([k, v]);
  });

  it("renders the layout with the inline logo, the console font and a dark theme", async () => {
    const html = await render(
      h(
        Layout,
        { preview: "Preview line", footer: "Why you get this." },
        h(Eyebrow, { tone: "urgent" }, "Security"),
        h(Title, null, "All agents are paused"),
        h(Paragraph, null, "Body <b>text</b>"),
        h(Action, { href: "https://console.example.test/#/access/agents" }, "Open in Locksmith"),
      ),
    );
    for (const img of LOGO_IMAGES) expect(html).toContain(`cid:${img.contentId}`);
    expect(html).toContain("Chakra Petch");
    expect(html).toContain("prefers-color-scheme: dark");
    // Only the wordmark on its white cover: no header bar around it. In dark the button is white, like the cover.
    expect(html).not.toContain("linear-gradient");
    expect(html).toContain(`.ls-action { background-color: ${ACTION_DARK} !important;`);
    expect(html).toContain(brand.dark.background);
    expect(html).toContain(brand.light.destructiveText);
    expect(html).toContain("Body &lt;b&gt;text&lt;/b&gt;");
    expect(html).toContain('href="https://console.example.test/#/access/agents"');
  });

  it("sets each step right beside its number", async () => {
    const html = await render(
      h(Steps, {
        rows: [
          ["1", "Create a project"],
          ["2", "Connect your agent"],
        ],
      }),
    );
    const cells = [...html.matchAll(/<td([^>]*)>([^<]*)</g)].map(([, attrs, text]) => [
      text,
      /width="24"/.test(attrs!),
    ]);
    expect(cells).toEqual([
      ["1", true],
      ["Create a project", false],
      ["2", true],
      ["Connect your agent", false],
    ]);
  });

  it("ships the logo as one PNG: the wordmark on its white cover", () => {
    for (const img of LOGO_IMAGES) expect(Buffer.from(img.content, "base64").subarray(1, 4).toString()).toBe("PNG");
    expect(LOGO_IMAGES.map((i) => i.contentId)).toEqual(["locksmith-logo"]);
  });
});

describe("icons", () => {
  it("can be seen on the light card and the dark one", async () => {
    const { iconColour } = await import("./brand.js");
    const light = (hex: string) => {
      const [r, g, b] = [1, 3, 5].map((i) => {
        const v = parseInt(hex.slice(i, i + 2), 16) / 255;
        return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r! + 0.7152 * g! + 0.0722 * b! + 0.05;
    };
    for (const tone of ["brand", "warning", "urgent", "good", "muted"] as const)
      for (const card of [brand.light.card, brand.dark.card]) {
        const [a, b] = [light(iconColour(tone)), light(card)];
        // WCAG 1.4.11: 3 to 1 for a picture.
        expect([tone, card, Math.max(a, b) / Math.min(a, b) >= 3]).toEqual([tone, card, true]);
      }
  });

  it("are drawn beside an eyebrow and in a tag, in the tone's colour, and named like the picture that is sent", async () => {
    const { iconImage, imagesIn, List } = await import("./brand.js");
    const html = await render(
      h(
        Layout,
        { preview: "p", footer: "f" },
        h(Eyebrow, { tone: "warning", icon: "card" }, "Billing"),
        h(List, { items: [{ title: "Over budget", badge: { text: "AWS", tone: "urgent", icon: "cloud" } }] }),
      ),
    );
    for (const img of [iconImage("card", "warning"), iconImage("cloud", "urgent")]) {
      expect(html.split(`cid:${img.contentId}`)).toHaveLength(2);
      expect(Buffer.from(img.content, "base64").subarray(1, 4).toString()).toBe("PNG");
    }
    expect(imagesIn(html).map((i) => i.contentId)).toEqual([
      "locksmith-logo",
      "locksmith-card-warning",
      "locksmith-cloud-urgent",
    ]);
    expect(iconImage("card", "warning").content).not.toBe(iconImage("card", "urgent").content);
  });
});

describe("structured parts", () => {
  it("render stats, callouts, lists, details and badges, and escape what they are given", async () => {
    const { Stats, Callout, SectionHeader, List, Details, MoreLink } = await import("./brand.js");
    const html = await render(
      h(
        Layout,
        { preview: "p", footer: "f" },
        h(Stats, {
          items: [
            { value: 2, label: "Decisions", tone: "warning" },
            { value: 0, label: "Stalled" },
          ],
        }),
        h(Callout, { tone: "urgent", title: "A hub job failed" }, "work: <b>502</b>"),
        h(SectionHeader, { count: 3 }, "Since the last summary"),
        h(List, {
          items: [
            {
              title: "<i>A</i>",
              href: "https://hub.example/a",
              meta: "moved",
              tone: "good",
              badge: { text: "Reply", tone: "brand" },
            },
            { title: "B" },
          ],
        }),
        h(Details, { rows: [["When", "Thu"]] }),
        h(MoreLink, { href: "https://hub.example/" }, "4 more"),
      ),
    );
    for (const s of [
      "Decisions",
      "A hub job failed",
      "Since the last summary",
      'href="https://hub.example/a"',
      "Reply",
      "When",
      "4 more",
    ])
      expect(html).toContain(s);
    expect(html).toContain("&lt;i&gt;A&lt;/i&gt;");
    expect(html).toContain("work: &lt;b&gt;502&lt;/b&gt;");
    expect(html).toContain(brand.light.destructiveWeak);
    expect(html).toMatch(/\.ls-weak-urgent \{ background-color: rgba\(240,124,108,0\.1\) !important; \}/);
  });
});
