/**
 * Telling which product an agent runs in from the names it goes by, and a tidy name to show for it. Pure, so the
 * console and the docs can use it without drawing anything.
 */

/** The logo ids the kit carries, matched against an agent's names in order; the first match wins. */
const FAMILIES: [RegExp, string][] = [
  [/claude/i, "claude"],
  [/cursor/i, "cursor"],
  [/codex|openai|chatgpt/i, "openai"],
  [/gemini/i, "gemini"],
  [/copilot|visual[ -]studio[ -]code|\bvs ?code\b/i, "copilot"],
  [/windsurf|codeium/i, "windsurf"],
  [/\bcline\b/i, "cline"],
  [/opencode/i, "opencode"],
  [/\bkiro\b/i, "kiro"],
  [/antigravity/i, "antigravity"],
];

/**
 * The logo for the first of `hints` that names a known product family: "Claude Code (plugin:acme:tools)",
 * "claude-code", "Cursor 2" all match. Null when none does.
 */
export function agentLogoFor(...hints: (string | null | undefined)[]): string | null {
  for (const h of hints) {
    if (!h) continue;
    const hit = FAMILIES.find(([re]) => re.test(h));
    if (hit) return hit[1];
  }
  return null;
}

/**
 * An agent's name split into what to show and the note it came with. Clients name themselves with a trailing
 * parenthesis: Claude Code adds "(plugin:<plugin>:<server>)" for a plugin's MCP server. That note moves to `via`
 * ("locksmith-gateway-dev plugin"), so lists show "Claude Code". A name without one comes back whole.
 */
export function agentLabel(name: string): { name: string; via: string | null } {
  const m = /^(.+?)\s*\(([^()]+)\)\s*$/.exec(name);
  if (!m) return { name, via: null };
  const note = m[2]!.trim();
  const plugin = /^plugin:([^:]+)(?::.*)?$/i.exec(note);
  return { name: m[1]!, via: plugin ? `${plugin[1]} plugin` : note };
}
