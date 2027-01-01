import { spaces } from "./data";

// The pages whose tabs are part of the page: moving between them keeps the heading and the tabs in place.
const TABBED = new Set(["members", "mcp", "notifications"]);

/**
 * The part of a route that makes it a new page, so the console shows its full-page loader only when this changes.
 * A change of tab, the toggle of environments or a filter is not a new page. A project page is
 * secrets/<project>/<tab> and an Agent Gateway page access/<tab>; an address that leaves out the tab
 * (`#/secrets/<project>`, `#/access`) opens the product's first tab, so it is the same page as that tab.
 */
export function pageKey(route: string[]): string {
  const [page = "", ...rest] = route;
  if (TABBED.has(page)) return page;
  const first = (product: string) => spaces[product]?.[0]?.[0] ?? "";
  if (page === "access") return `access/${rest[0] ?? first("access")}`;
  if (page === "secrets" && rest[0]) return `secrets/${rest[0]}/${rest[1] ?? first("secrets")}`;
  // One environment's page draws its own tabs (Projects, Settings): moving between them is the same page.
  if (page === "environments" && rest[0]) return `environments/${rest[0]}`;
  // So do single sign-on and SCIM provisioning (see ./setting-page.ts).
  if (page === "settings" && (rest[0] === "sso" || rest[0] === "scim")) return `settings/${rest[0]}`;
  return route.slice(0, 3).join("/");
}

/** A part of an address, decoded ("Web%20App" is "Web App"); a part that is not valid percent-encoding stays as it is. */
export function decodePart(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

/**
 * A route with its project named as the console names projects. A project page (`#/secrets/<project>/…`,
 * `#/projects/<project>/…`) may name its project by its public id (`prj_…`, see `nameOf`) or by its name, encoded
 * ("Web%20App") or not, so old links by name keep working.
 */
export function projectRoute(route: string[], nameOf: (id: string) => string | undefined = () => undefined): string[] {
  const [page, project, ...rest] = route;
  if ((page !== "secrets" && page !== "projects") || !project) return route;
  const name = decodePart(project);
  return [page, (name.startsWith("prj_") && nameOf(name)) || name, ...rest];
}

/** The address part for a project or environment name: "Web App" is "Web%20App". */
export const part = (name: string) => encodeURIComponent(name);
