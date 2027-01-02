// Service accounts' access and keys.
import { api } from "./ids";
import type { ApiKeyView, NewApiKeyInput } from "./account";

/** What a service account may do in the API. All its keys have it. */
export interface ServiceAccountAccessView {
  access: Record<string, string>;
  all_projects: boolean;
  project_ids: string[];
  /** It may change production and restricted secrets too. */
  production: boolean;
  /** Make and remove agent identities and give access. Needs every project and `agent_access` at `change`. */
  manage_agents: boolean;
}
const accountPath = (id: string, rest: string) => `/v1/service-accounts/${encodeURIComponent(id)}/${rest}` as const;
export const serviceAccountAccess = (id: string) =>
  api!.send<ServiceAccountAccessView>("GET", accountPath(id, "access"));
export const setServiceAccountAccess = (id: string, access: ServiceAccountAccessView) =>
  api!.send<ServiceAccountAccessView>("PUT", accountPath(id, "access"), access);
export async function serviceAccountKeys(id: string, cursor: string | null) {
  const query = cursor ? `?${new URLSearchParams({ cursor }).toString()}` : "";
  const page = await api!.send<{ items: ApiKeyView[]; next?: string }>("GET", accountPath(id, `api-keys${query}`));
  return { items: page.items, next: page.next ?? null };
}
export const createServiceAccountKey = (
  id: string,
  input: Pick<NewApiKeyInput, "name" | "allowed_cidrs" | "expires_in_days"> & {
    reads_production: boolean;
  },
) => api!.send<{ api_key: ApiKeyView; key: string }>("POST", accountPath(id, "api-keys"), input);
