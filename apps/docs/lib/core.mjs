// What the build (Node) and the site (React) both need to agree on: where a page lives, its front matter, its
// heading anchors and where its links point. Plain JavaScript so the build script runs it without a compiler.

/** The plans a page can be on, as readers know them. */
export const PLANS = /** @type {const} */ (["free", "team", "business", "enterprise"]);
/** Where a page's feature runs. */
export const RUNS = /** @type {const} */ (["cloud", "self-hosted"]);

/**
 * Whether a page's feature is still to come: its `since` (front matter, `0.2.0`) is a later version than `latest`, the
 * newest release. Once that release is out the page stops saying so by itself.
 */
export function isUpcoming(since, latest) {
  if (!since) return false;
  const parts = (v) => v.split("-")[0].split(".").map(Number);
  const [a, b] = [parts(since), parts(latest)];
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

/** Heading anchors as GitHub makes them, so links work on GitHub and on the site. */
export function slug(text) {
  return String(text)
    .toLowerCase()
    .replace(/<[^>]+>/g, "")
    .replace(/&[a-z]+;/g, "")
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .trim()
    .replace(/\s+/g, "-");
}

/** A slugger that numbers repeats the way GitHub does: `setup`, `setup-1`, `setup-2`. */
export function slugger() {
  const seen = new Map();
  return (text) => {
    const base = slug(text);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return n ? `${base}-${n}` : base;
  };
}

/** Markdown inline text without its markup, for titles, the table of contents and search. */
export function plain(md) {
  return String(md)
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]*)`/g, "$1")
    .replace(/(\*\*|__|\*|_)(.*?)\1/g, "$2")
    .replace(/<[^>]+>/g, "")
    .trim();
}

/**
 * Splits a page into its front matter and its Markdown. Front matter is a `---` block of `key: value` lines; a value
 * in brackets is a list (`plans: [team, business, enterprise]`).
 */
export function frontMatter(source) {
  const m = /^---\n([\s\S]*?)\n---\n?/.exec(source);
  if (!m) return { data: {}, body: source };
  /** @type {Record<string, string | string[]>} */
  const data = {};
  for (const line of m[1].split("\n")) {
    const kv = /^([a-z_]+):\s*(.*)$/.exec(line.trim());
    if (!kv) continue;
    const value = kv[2].trim();
    data[kv[1]] = value.startsWith("[")
      ? value
          .slice(1, -1)
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : value.replace(/^"(.*)"$/, "$1");
  }
  return { data, body: source.slice(m[0].length) };
}

/** The address of the page kept in `file` (relative to content/): `a/b.md` is `/a/b/`, `a/index.md` is `/a/`. */
export function routeOf(file) {
  const path = file.replace(/\\/g, "/").replace(/\.md$/, "");
  if (path === "index") return "/";
  return `/${path.replace(/\/index$/, "")}/`;
}

/** Where a link in the page kept in `file` points: a relative `.md` link becomes the page's address. */
export function resolveLink(href, file) {
  if (/^([a-z]+:|#|\/\/)/i.test(href)) return href;
  if (href.startsWith("/")) return href;
  const [path, hash] = href.split("#");
  if (!path) return href;
  if (!path.endsWith(".md")) return href;
  const parts = file.replace(/\\/g, "/").split("/").slice(0, -1);
  for (const seg of path.split("/")) {
    if (seg === "..") parts.pop();
    else if (seg !== ".") parts.push(seg);
  }
  return routeOf(parts.join("/")) + (hash ? `#${hash}` : "");
}

/** The callout kinds, written as GitHub alerts (`> [!NOTE]`) so the page also reads right on GitHub. */
export const CALLOUTS = /** @type {const} */ ([
  "NOTE",
  "TIP",
  "IMPORTANT",
  "WARNING",
  "CAUTION",
  "CLOUD",
  "SELF-HOSTED",
]);

/** The tab label of a fenced block (```bash tab="macOS"), or null. */
export function tabOf(info) {
  return /\btab="([^"]+)"/.exec(info ?? "")?.[1] ?? null;
}

/** The title of a fenced block (```toml title="agent-policy.toml"), or null. */
export function titleOf(info) {
  return /\btitle="([^"]+)"/.exec(info ?? "")?.[1] ?? null;
}

/** The language of a fenced block: its first word. */
export function langOf(info) {
  return (info ?? "").trim().split(/\s+/)[0] || "";
}
