// Fixed facts about the site.

export const REPO = "https://github.com/locksmith-hq/locksmith";
/** The landing page, where the waiting list and the product pages live. */
export const HOME = "https://www.withlocksmith.com/";
export const EDIT_BASE = `${REPO}/edit/main/apps/docs/content/`;
export const RELEASES = `${REPO}/releases`;

/** The latest release. scripts/set-version.sh rewrites it, and the `VERSION=` lines in content/, at each release. */
const LATEST = "0.1.1";

/** The latest release, for what is still to come (`since` in a page's front matter). */
export const LATEST_RELEASE: string = LATEST;

/** The docs versions. Pages under content/ are the current one; older ones will be built from release tags. */
export const VERSIONS = [{ id: "0.1", label: LATEST, current: true }] as const;

/** The path the site is served under, with a trailing slash. */
export const BASE: string = import.meta.env.BASE_URL;

/** A page address (`/a/b/`) as a link under BASE. */
export const href = (route: string) => BASE.replace(/\/$/, "") + route;
