import { pages } from "virtual:docs-pages";

import type { PageMeta } from "./types";

const byRoute = new Map(pages.map((p) => [p.route, p]));

/** The page at an address, if there is one. */
export const pageAt = (route: string): PageMeta | undefined => byRoute.get(route);

export { pages };
