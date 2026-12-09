// Each page's Markdown, one chunk per page, loaded when the page opens (and by the prerender).
const loaders = import.meta.glob("../content/**/*.md", { query: "?raw", import: "default" }) as Record<
  string,
  () => Promise<string>
>;

/** The Markdown of the page kept in `file` (relative to content/), or null. */
export async function loadSource(file: string): Promise<string | null> {
  const load = loaders[`../content/${file}`];
  return load ? load() : null;
}
