/**
 * "Dana Levi" -> "DL", "dana@acme.example" -> "D", "acme-api" -> "AA", "Postgres (orders)" -> "PO". At most two
 * letters, upper case. Each word's first letter or digit: brackets and other marks are skipped, never shown.
 */
export function initials(name: string): string {
  const words = name
    .replace(/@.*$/, "")
    .split(/[\s._-]+/)
    .map((w) => w.match(/[\p{L}\p{N}]/u)?.[0])
    .filter((c): c is string => Boolean(c));
  const letters = words.length > 1 ? [words[0]!, words[words.length - 1]!] : words.slice(0, 1);
  return letters.map((c) => c.toUpperCase()).join("") || "?";
}
