// Writes every email as an HTML page of its own, and an index of them all, to look at in a browser:
//   just emails [--out <folder>] [more catalogs]      (default target/emails)
// A private build adds its own emails with a catalog file of the same shape as email_catalog.json.
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { type CatalogEntry, readCatalog, renderVariant } from "../src/catalog.js";

// npm runs a package's script in the package's folder; paths are from where the person is.
const from = process.env.INIT_CWD ?? process.cwd();
const args = process.argv.slice(2);
const at = args.indexOf("--out");
const out = resolve(from, at < 0 ? "target/emails" : args.splice(at, 2)[1]!);
const entries: CatalogEntry[] = [
  readCatalog(),
  ...args.map((f) => readCatalog(pathToFileURL(resolve(from, f)))),
].flat();

mkdirSync(out, { recursive: true });
const text = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const sent = { on: "On by default", off: "Off by default (inbox only)", always: "Always sent" };
const index: string[] = [];
let count = 0;
for (const e of entries) {
  index.push(`<h2>${text(e.name)}</h2><p>${text(e.group)} · to ${text(e.to)} · ${sent[e.sent]}</p>`);
  for (const [i, v] of e.variants.entries()) {
    const file = `${e.id}-${i}.html`;
    writeFileSync(join(out, file), await renderVariant(v));
    index.push(
      `<details><summary>${text(v.when)}: ${text(v.subject)}</summary>` +
        `<iframe loading="lazy" title="${text(v.subject)}" src="${file}"></iframe></details>`,
    );
    count += 1;
  }
}
writeFileSync(
  join(out, "index.html"),
  `<!doctype html><meta charset="utf-8"><title>Locksmith emails</title><style>:root{color-scheme:light dark}` +
    `body{font:15px system-ui;max-width:760px;margin:32px auto;padding:0 16px}iframe{width:100%;height:640px;border:1px solid #8886}` +
    `summary{cursor:pointer;padding:6px 0}h2{margin:28px 0 4px}p{margin:0 0 6px;opacity:.7}</style>\n${index.join("\n")}\n`,
);
console.log(`${entries.length} emails in ${count} wordings: ${join(out, "index.html")}`);
