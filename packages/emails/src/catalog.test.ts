import { describe, expect, it } from "vitest";
import { readCatalog, renderVariant, withPictures } from "./catalog.js";

describe("the email catalog", () => {
  it("lists each email once and every one renders with its pictures", async () => {
    const all = readCatalog();
    expect(new Set(all.map((e) => e.id)).size).toBe(all.length);
    expect(all.some((e) => e.id === "account.invite") && all.some((e) => e.id === "agents.paused")).toBe(true);
    const decoy = all.find((e) => e.id === "honey.triggered")!.variants[0]!;
    const html = await renderVariant(decoy);
    expect(html).toContain("A decoy was used");
    expect(html).not.toContain("cid:");
  });

  it("shows an email another template drew as it is", async () => {
    const html = '<p>Drawn</p><img src="cid:locksmith-logo">';
    const drawn = await renderVariant({ when: "Now", subject: "Drawn", title: "Drawn", html });
    expect(drawn).toMatch(/^<p>Drawn<\/p><img src="data:image\/png;base64,/);
  });

  it("leaves a picture it does not know, so a check sees that it is missing", () => {
    expect(withPictures('<img src="cid:nothing">')).toBe('<img src="cid:nothing">');
  });
});
