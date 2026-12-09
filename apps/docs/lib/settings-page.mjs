// The tables of the self-hosting Settings reference, generated from settings.mjs into content/ so the page reads the
// same on GitHub. `npm run gen -w @locksmith/docs` rewrites them; the build fails when they are stale.
import { join } from "node:path";

import { groups, settings } from "../settings.mjs";

export const SETTINGS_PAGE = join(import.meta.dirname, "..", "content/self-hosting/settings.md");
const START =
  "<!-- settings-reference:start (generated from apps/docs/settings.mjs: npm run gen -w @locksmith/docs) -->";
const END = "<!-- settings-reference:end -->";

const cell = (text) => String(text).replace(/\|/g, "\\|").replace(/\n/g, " ");

/** The Settings reference page with its generated part replaced by the current tables. */
export function settingsPage(source) {
  const [start, end] = [source.indexOf(START), source.indexOf(END)];
  if (start < 0 || end < start) throw new Error(`${SETTINGS_PAGE} has lost its ${START} / ${END} markers`);
  return `${source.slice(0, start + START.length)}\n\n${settingsMarkdown()}\n\n${source.slice(end)}`;
}

/** The Settings reference tables, as Markdown. */
export function settingsMarkdown() {
  return groups
    .map((g) => {
      const rows = settings
        .filter((s) => s.group === g.id)
        .map((s) => `| \`${s.name}\`${s.secret ? " *secret*" : ""} | ${cell(s.default)} | ${cell(s.meaning)} |`);
      return [`## ${g.title}`, "", g.where, "", "| Setting | Default | Meaning |", "|---|---|---|", ...rows].join("\n");
    })
    .join("\n\n");
}
