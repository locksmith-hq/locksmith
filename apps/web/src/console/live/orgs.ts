// The workspaces a user may open, and the one that is open.
import { localZone } from "../time";
import * as seed from "../data";
import { api } from "./ids";

/** One of the signed-in person's organizations, as `GET /v1/orgs` lists them. */
export interface OrgChoice {
  id: string;
  name: string;
  role: string;
}
export const ORG_KEY = "locksmith.org";
export const cap = (role: string) => role[0]!.toUpperCase() + role.slice(1);
export let orgs: OrgChoice[] = [];
export let chosen = -1;
export const setOrgs = (list: OrgChoice[], open: number) => {
  orgs = list;
  chosen = open;
};
// The organization the console is showing, for the calls that name it in their path.
export let currentOrg = "";
/** The current org's `seal_ref`, what a pasted share value is bound to. */
export let currentOrgRef = "";
export const setCurrentOrg = (id: string, ref: string) => {
  currentOrg = id;
  currentOrgRef = ref;
};

/** The browser's IANA time zone (`Asia/Jerusalem`), or undefined when it gives none. Always the browser's, whatever
 * zone the viewer chose to see the console in: emails go to the person, not to this page. */
export function browserTimeZone(): string | undefined {
  try {
    const zone = localZone();
    return zone && zone.length <= 64 ? zone : undefined;
  } catch {
    return undefined;
  }
}

/** Remembers, in this browser only, which organization to open next time. An id is not a secret. */
export function rememberOrg(orgId: string) {
  try {
    localStorage.setItem(ORG_KEY, orgId);
  } catch {
    // Storage can be blocked; the console then opens the first workspace the person is in.
  }
}
/**
 * The organization to open: the one this browser last chose if the person is still in it, else `fallback` (the
 * workspace whose single sign-on they came through), else the first one they are in.
 */
export function chooseOrg(list: OrgChoice[], fallback: string | null = null): OrgChoice | undefined {
  let want: string | null = null;
  try {
    want = localStorage.getItem(ORG_KEY);
  } catch {
    // As above.
  }
  return list.find((o) => o.id === want) ?? list.find((o) => o.id === fallback) ?? list[0];
}
/**
 * The organizations the console offers, and the workspace to open when nothing was chosen. Every workspace is one kind
 * (decision WA-2), so all of them show. A person who signed in through a workspace's own single sign-on (`GET /v1/me`
 * names it) opens that workspace first. The API's word counts only for a workspace the person is in.
 */
export function openableOrgs(
  list: OrgChoice[],
  singleSignOnWorkspace: string | null,
): { orgs: OrgChoice[]; ssoWorkspace: string | null } {
  const sso = list.some((o) => o.id === singleSignOnWorkspace) ? singleSignOnWorkspace : null;
  return { orgs: list, ssoWorkspace: sso };
}
/** Opens the console again on fresh data: everything is read once per page load. */
export function reopen() {
  location.hash = "#/home";
  location.reload();
}
/** The workspace the console opens on: the chosen organization, or the sample data's organization. */
export const startWorkspace = () => (chosen >= 0 ? chosen : seed.workspaces.length > 1 ? 1 : 0);
/**
 * Opens another of the person's organizations: the page reloads on its data, since everything is read once
 * per page load. False on sample data, where the caller keeps its own behaviour.
 */
export function switchOrg(i: number): boolean {
  const o = orgs[i];
  if (!o) return false;
  rememberOrg(o.id);
  makeDefault(o.id);
  reopen();
  return true;
}

/** The workspace a link names (`#/export/<workspace>/…`, `#/workspace/<workspace>/…`), when the address is such a link. */
export const linkedOrg = (hash: string): string | undefined => /^#\/(?:export|workspace)\/([\w-]+)\//.exec(hash)?.[1];

/**
 * Whether a link's workspace is the one on screen (`open`), another one the user is in (`other`) or none of theirs.
 * With `go`, the console opens the other one, at the same address.
 */
export function openWorkspace(id: string, go = false): "open" | "other" | "none" {
  if (chosen < 0 || orgs[chosen]?.id === id) return "open";
  if (!orgs.some((o) => o.id === id)) return "none";
  if (go) {
    rememberOrg(id);
    location.reload();
  }
  return "other";
}

/**
 * Makes the workspace the one a request that names none acts in, as an agent's MCP calls do (`PUT
 * /v1/me/workspace`, decision WA-2). Only an explicit switch does this, not every request that names a workspace,
 * so a second tab on another workspace never moves an agent. Best effort: the console still opens it on failure.
 */
export function makeDefault(id: string) {
  void api?.send("PUT", "/v1/me/workspace", { workspace: id }).catch(() => undefined);
}
