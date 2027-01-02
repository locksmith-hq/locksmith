// The user's own account: its events, devices, deletion and API keys.
import { api } from "./ids";
import { currentOrg, rememberOrg } from "./orgs";

/** One event of the signed-in user's own account log (`GET /v1/me/activity`), as the API names it. */
export interface AccountEventView {
  seq: number;
  at: string;
  kind: string;
  outcome: string;
  actor: string;
  attrs: Record<string, unknown>;
  digest: string;
}
/** A page of the signed-in user's account log, newest first, from `cursor` (the previous page's `next`). */
export async function accountEvents(
  cursor: string | null,
): Promise<{ items: AccountEventView[]; next: string | null }> {
  const page = await api!.send<{ items: AccountEventView[]; next?: string }>(
    "GET",
    `/v1/me/activity${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`,
  );
  return { items: page.items, next: page.next ?? null };
}

/** What deleting the account does to one workspace. */
export interface DeletionWorkspace {
  id: string;
  name: string;
  /** `needs_owner` and `install` stop the deletion until someone else is an owner; `kept` stops it for `reason`. */
  outcome: "left" | "deleted" | "needs_owner" | "install" | "kept";
  reason?: string;
  other_members: number;
  secret_count: number;
}
/** What deleting the account does, or when it is erased once the user asked (`GET /v1/me/deletion`). */
export interface AccountDeletionView {
  erase_after?: string;
  email?: string;
  managed: boolean;
  undo_days: number;
  workspaces: DeletionWorkspace[];
}
export const myDeletion = () => api!.send<AccountDeletionView>("GET", "/v1/me/deletion");
export const deleteMyAccount = (confirm: string) =>
  api!.send<{ erase_after: string }>("POST", "/v1/me/deletion", { confirm });

/** A deleted workspace its owner can still bring back (`GET /v1/me/deleted-orgs`). */
export interface DeletedWorkspace {
  id: string;
  name: string;
  deleted_at: string;
  erase_after: string;
}
export const myDeletedWorkspaces = async () =>
  (await api!.send<{ items: DeletedWorkspace[] }>("GET", "/v1/me/deleted-orgs")).items;
export const restoreWorkspace = (id: string) =>
  api!.send<unknown>("POST", `/v1/orgs/${encodeURIComponent(id)}/restore`, {});
/** The number of secrets in the workspace the console is showing, as its owner deletes it. */
export const currentSecretCount = async () =>
  (await myDeletion()).workspaces.find((w) => w.id === currentOrg)?.secret_count;
/** Opens one page of one of the user's workspaces; another workspace than the one shown needs a reload. */
export function openWorkspaceAt(orgId: string, hash: string) {
  location.hash = hash;
  if (!api || orgId === currentOrg) return;
  rememberOrg(orgId);
  location.reload();
}

/** A browser the user signed in to the console from (`GET /v1/me/devices`), as the API names it. */
export interface DeviceView {
  id: string;
  /** `computer`, `phone`, `tablet`, `unknown`, or a kind a newer API adds. */
  kind: string;
  browser?: string;
  os?: string;
  current: boolean;
  signed_in: boolean;
  first_seen_at: string;
  last_seen_at: string;
  ip?: string;
  location?: string;
}
export const myDevices = async () => (await api!.send<{ items: DeviceView[] }>("GET", "/v1/me/devices")).items;
export const signOutDevice = (id: string) => api!.send<unknown>("DELETE", `/v1/me/devices/${encodeURIComponent(id)}`);
export const signOutOtherDevices = () => api!.send<unknown>("POST", "/v1/me/devices/sign-out-others", {});

/** An API key, as the lists show it: never its text. It is a user's or a service account's. */
export interface ApiKeyView {
  id: string;
  /** The user it acts as; a service account's key has `service_account_id` instead. */
  user_id?: string;
  service_account_id?: string;
  name: string;
  prefix: string;
  last4: string;
  /** Area to level; an area left out is closed to the key. */
  access: Record<string, string>;
  all_projects: boolean;
  project_ids: string[];
  allowed_cidrs: string[];
  /** A service account's key that also reads secrets in production environments. */
  reads_production?: boolean;
  state: "active" | "expired" | "revoked";
  replaced_by?: string;
  created_at: string;
  expires_at: string;
  last_used_at?: string;
  last_used_ip?: string;
}
/** The workspace's rules for its users' API keys. */
export interface ApiKeyRules {
  enabled: boolean;
  max_days: number;
  max_days_presets: number[];
  max_per_user: number;
  /** For each shorter limit, how many keys would outlast it. Empty for a user who cannot change the limit. */
  outlasting: { max_days: number; keys: number }[];
}
export interface NewApiKeyInput {
  name: string;
  access: Record<string, string>;
  all_projects: boolean;
  project_ids: string[];
  allowed_cidrs: string[];
  expires_in_days: number;
}
/** A page of API keys: the signed-in user's, or everyone's for whoever may manage them. */
export async function apiKeys(
  all: boolean,
  cursor: string | null,
): Promise<{ items: ApiKeyView[]; next: string | null }> {
  const query = new URLSearchParams({
    ...(all ? { all: "true" } : {}),
    ...(cursor ? { cursor } : {}),
  }).toString();
  const page = await api!.send<{ items: ApiKeyView[]; next?: string }>(
    "GET",
    `/v1/api-keys${query ? `?${query}` : ""}`,
  );
  return { items: page.items, next: page.next ?? null };
}
/** Makes a key. Its text is in this answer and in no other. */
export const createApiKey = (input: NewApiKeyInput) =>
  api!.send<{ api_key: ApiKeyView; key: string }>("POST", "/v1/api-keys", input);
export const replaceApiKey = (id: string, overlapHours: number, expiresInDays: number) =>
  api!.send<{ api_key: ApiKeyView; key: string }>("POST", `/v1/api-keys/${encodeURIComponent(id)}/replace`, {
    overlap_hours: overlapHours,
    expires_in_days: expiresInDays,
  });
export const revokeApiKey = (id: string) => api!.send<unknown>("DELETE", `/v1/api-keys/${encodeURIComponent(id)}`);
export const apiKeyRules = () => api!.send<ApiKeyRules>("GET", "/v1/api-keys/settings");
export type ApiKeyRulesChange = {
  enabled?: boolean;
  max_days?: number;
  shorten_existing?: boolean;
};
export const setApiKeyRules = (change: ApiKeyRulesChange) =>
  api!.send<ApiKeyRules>("PUT", "/v1/api-keys/settings", change);
