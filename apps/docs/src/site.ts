// Fixed facts about the site.

export const REPO = "https://github.com/locksmith-hq/locksmith";
/** The landing page, where the waiting list and the product pages live. */
export const HOME = "https://www.withlocksmith.com/";
export const EDIT_BASE = `${REPO}/edit/main/apps/docs/content/`;
export const RELEASES = `${REPO}/releases`;

/** The docs versions. Pages under content/ are the current one; older ones will be built from release tags. */
export const VERSIONS = [{ id: "0.1", label: "0.1 beta", current: true }] as const;

/** The path the site is served under, with a trailing slash. */
export const BASE: string = import.meta.env.BASE_URL;

/** A page address (`/a/b/`) as a link under BASE. */
export const href = (route: string) => BASE.replace(/\/$/, "") + route;
