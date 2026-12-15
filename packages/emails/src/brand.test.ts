import { readFileSync } from "node:fs";
import { render } from "@react-email/components";
import { createElement as h } from "react";
import { describe, expect, it } from "vitest";
import { ACTION_DARK, Action, Eyebrow, LOGO_IMAGES, Layout, Paragraph, Title, brand } from "./brand.js";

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
        { preview: "Preview line", tag: "Acme", footer: "Why you get this." },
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

  it("ships the logo as one PNG: the wordmark on its white cover", () => {
    for (const img of LOGO_IMAGES) expect(Buffer.from(img.content, "base64").subarray(1, 4).toString()).toBe("PNG");
    expect(LOGO_IMAGES.map((i) => i.contentId)).toEqual(["locksmith-logo"]);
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
