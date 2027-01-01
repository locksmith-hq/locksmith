export interface Heading {
  depth: number;
  text: string;
  id: string;
}

/** A page, as the site knows it before its text loads (lib/pages.mjs). */
export interface PageMeta {
  route: string;
  /** The file under content/. */
  file: string;
  title: string;
  description: string;
  /** The label in the sidebar. */
  nav: string;
  plans: ("free" | "team" | "business" | "enterprise")[];
  runs: ("cloud" | "self-hosted")[];
  status: string | null;
  /** The release the page's feature comes with, when the docs were first written before it. */
  since: string | null;
  layout: "page" | "home";
  headings: Heading[];
  updated: string | null;
}
