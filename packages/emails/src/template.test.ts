import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildSamples, buildTemplate, fileText, SAMPLES_FILE, SLOT, TEMPLATE_FILE } from "./template.js";

const committed = (file: string) => readFileSync(new URL(`../../../${file}`, import.meta.url), "utf8");
const stale = "is out of date: run `npm run templates -w @locksmith/emails` and commit the result";

describe("the notification email template the Rust API fills in", () => {
  it("is what react-email renders today", async () => {
    expect(committed(TEMPLATE_FILE) === fileText(await buildTemplate()), `${TEMPLATE_FILE} ${stale}`).toBe(true);
    expect(committed(SAMPLES_FILE) === fileText(await buildSamples()), `${SAMPLES_FILE} ${stale}`).toBe(true);
  });

  it("has each placeholder where the API expects it, once", async () => {
    const t = await buildTemplate();
    const count = (s: string, part: string) => s.split(part).length - 1;
    for (const tone of ["brand", "warning", "urgent"]) {
      const p = t.tones[tone]!;
      for (const slot of [
        SLOT.icon,
        SLOT.product,
        SLOT.failed,
        SLOT.title,
        SLOT.body,
        SLOT.preview,
        SLOT.previewPad,
        SLOT.code,
      ])
        expect([tone, slot, count(p.head, slot)]).toEqual([tone, slot, 1]);
      expect([count(p.row, SLOT.label), count(p.row, SLOT.value)]).toEqual([1, 1]);
      expect([count(p.action, SLOT.href), count(p.action, SLOT.action)]).toEqual([1, 1]);
      expect(count(p.code, SLOT.codeValue)).toBe(1);
      expect(count(p.tail, SLOT.footer)).toBe(1);
      expect(p.head).toContain(SLOT.icon + SLOT.product);
      expect(count(p.icon, SLOT.iconId)).toBe(1);
      for (const [section, icon] of Object.entries(t.sections))
        expect([section, p.icons[icon]?.slice(0, 5)]).toEqual([section, "iVBOR"]);
    }
    expect(t.inline.map((i) => i.content_id)).toEqual(["locksmith-logo"]);
  });
});
