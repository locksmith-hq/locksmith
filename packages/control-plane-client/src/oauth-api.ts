// What the Connections screens (web console and desktop) need: the metadata routes of the NestJS API
// (`/v1/oauth/providers`, `/connections`, `/connection-grants`) plus the gateway client. Metadata only:
// nothing here carries a provider token.
import {
  createGatewayClient,
  OAuthError,
  type ConnectionSummary,
  type ConnectRequest,
  type ConnectResponse,
  type GatewayClient,
  type OAuthErrorSlug,
  type ProviderSummary,
} from "./oauth";
import { oauthConnections, oauthProviders } from "./oauth-fixtures";

/** A connection grant as the API lists it (`grantSummary` in `apps/api`). */
export interface ConnectionGrantSummary {
  id: string;
  agent_id: string;
  connection_id: string;
  provider: string;
  created_at: string;
  expires_at?: string;
}

export interface NewConnectionGrant {
  agent_id: string;
  connection_id: string;
  expires_at?: string;
}

export interface ConnectionsApi extends GatewayClient {
  providers(): Promise<ProviderSummary[]>;
  connections(): Promise<ConnectionSummary[]>;
  grants(): Promise<ConnectionGrantSummary[]>;
  createGrant(body: NewConnectionGrant): Promise<ConnectionGrantSummary>;
  revokeGrant(id: string): Promise<void>;
}

/** The real thing: the API on `apiBase`, the gateway on `gatewayBase`, one bearer token for both. */
export function createConnectionsApi(
  apiBase: string,
  gatewayBase: string,
  getToken?: () => string | undefined,
  fetchFn: typeof fetch = (...a) => globalThis.fetch(...a),
): ConnectionsApi {
  const base = apiBase.replace(/\/+$/, "");
  const gateway = createGatewayClient(gatewayBase, getToken, fetchFn);
  async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const token = getToken?.();
    const r = await fetchFn(`${base}${path}`, {
      method,
      headers: {
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
    if (!r.ok) throw new OAuthError(r.status, null);
    return r.status === 204 ? (undefined as T) : ((await r.json()) as T);
  }
  const items = async <T>(path: string) => (await call<{ items: T[] }>("GET", path)).items;
  return {
    ...gateway,
    providers: () => items("/v1/oauth/providers"),
    connections: () => items("/v1/oauth/connections"),
    grants: () => items("/v1/oauth/connection-grants"),
    createGrant: (b) => call("POST", "/v1/oauth/connection-grants", b),
    revokeGrant: (id) => call("DELETE", `/v1/oauth/connection-grants/${encodeURIComponent(id)}`),
  };
}

/**
 * In-memory API over the fixtures, for the sample-data console and for tests. `connect` hands back an
 * authorize URL on the provider's own host; `confirm` and `disconnect` change the in-memory list.
 */
export function sampleConnectionsApi(
  seed: { providers?: ProviderSummary[]; connections?: ConnectionSummary[] } = {},
): ConnectionsApi {
  const providers = seed.providers ?? oauthProviders;
  let conns = [...(seed.connections ?? oauthConnections)];
  let grants: ConnectionGrantSummary[] = [];
  const flows = new Map<string, string>();
  let n = 0;
  const fail = (status: number, slug: OAuthErrorSlug | null = null): never => {
    throw new OAuthError(status, slug);
  };
  return {
    providers: async () => providers,
    connections: async () => conns,
    grants: async () => grants,
    createGrant: async (b) => {
      const c = conns.find((x) => x.id === b.connection_id);
      if (!c || c.status !== "connected") return fail(409, "connection_needs_reconnect");
      const g: ConnectionGrantSummary = {
        id: `sample-grant-${++n}`,
        agent_id: b.agent_id,
        connection_id: b.connection_id,
        provider: c.provider,
        created_at: new Date().toISOString(),
        ...(b.expires_at ? { expires_at: b.expires_at } : {}),
      };
      grants = [...grants, g];
      return g;
    },
    revokeGrant: async (id) => {
      grants = grants.filter((g) => g.id !== id);
    },
    connect: async (b: ConnectRequest): Promise<ConnectResponse> => {
      if (!providers.some((p) => p.provider === b.provider)) return fail(404, "unknown_provider");
      const flow_id = `sample-flow-${++n}`;
      flows.set(flow_id, b.provider);
      return { flow_id, authorize_url: `https://${b.provider}.example/authorize?flow=${flow_id}` };
    },
    confirm: async (flowId) => {
      const provider = flows.get(flowId);
      if (!provider) return fail(404, "flow_not_found");
      flows.delete(flowId);
      const c: ConnectionSummary = {
        id: `sample-connection-${++n}`,
        provider,
        account_login: "alice-dev",
        account_id: "4242",
        scopes: providers.find((p) => p.provider === provider)?.scopes ?? [],
        status: "connected",
        connected_at: new Date().toISOString(),
      };
      conns = [...conns.filter((x) => x.provider !== provider), c];
      return c;
    },
    disconnect: async (id) => {
      const c = conns.find((x) => x.id === id);
      if (!c) return fail(404, null);
      conns = conns.filter((x) => x.id !== id);
      grants = grants.filter((g) => g.connection_id !== id);
      const supported = providers.find((p) => p.provider === c.provider)?.revoke_supported ?? false;
      return { ...c, status: "revoked", revoked_at_provider: supported };
    },
  };
}
