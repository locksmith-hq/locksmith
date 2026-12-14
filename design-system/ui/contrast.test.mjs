// Text on the session list stays at 4.5:1 or more (WCAG AA) in both themes, where axe found it short: the scope
// chip on a selected live card (a brand-weak chip on a brand-weak row), and the muted email in an ended card's name.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const css = readFileSync(`${import.meta.dirname}/styles/tokens.css`, "utf8");
const block = (open) => {
  const at = css.indexOf(open);
  return Object.fromEntries(
    [...css.slice(at, css.indexOf("}", at)).matchAll(/--([\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2].trim()]),
  );
};
const light = block(":root, [data-theme] {");
const dark = { ...light, ...block(':root[data-theme="dark"], [data-theme="dark"] {') };

// "#rrggbb" or "rgba(r,g,b,a)" as [r, g, b, a].
const rgba = (v) => {
  if (v.startsWith("#")) return [1, 3, 5].map((i) => parseInt(v.slice(i, i + 2), 16)).concat(1);
  const n = /rgba?\(([^)]+)\)/.exec(v)[1].split(",").map(Number);
  return [n[0], n[1], n[2], n[3] ?? 1];
};
const over = (fg, bg) => [0, 1, 2].map((i) => fg[i] * fg[3] + bg[i] * (1 - fg[3])).concat(1);
const lum = (c) =>
  c
    .slice(0, 3)
    .map((x) => x / 255)
    .map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4))
    .reduce((s, x, i) => s + x * [0.2126, 0.7152, 0.0722][i], 0);
const ratio = (a, b) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

for (const [name, t] of [
  ["light", light],
  ["dark", dark],
]) {
  for (const page of ["background", "card"]) {
    test(`${name}: the scope chip on a selected card on the ${page} is 4.5:1 or more`, () => {
      const row = over(
        rgba(t["state-selected"] === "var(--brand-weak)" ? t["brand-weak"] : t["state-selected"]),
        rgba(t[page]),
      );
      const chip = over(rgba(t["brand-weak"]), row);
      assert.ok(ratio(rgba(t["scope-text"]), chip) >= 4.5, `${ratio(rgba(t["scope-text"]), chip).toFixed(2)}:1`);
    });
    test(`${name}: muted text (an ended card's name and email) on the ${page} is 4.5:1 or more`, () => {
      const bg = rgba(t[page]);
      assert.ok(ratio(rgba(t["muted-foreground"]), bg) >= 4.5);
    });
  }
}

test("an ended card's name is not faded with opacity, which would fade the muted email in it below 4.5:1", () => {
  const components = readFileSync(`${import.meta.dirname}/styles/components.css`, "utf8");
  const fades = components.split("\n").filter((l) => /\.ls-session-name[^{]*\{[^}]*opacity/.test(l));
  assert.deepEqual(fades, []);
});
