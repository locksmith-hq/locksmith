// Which ConnectionsApi the console uses. Lead decision (roadmap #454): same-origin paths by default, a
// build-time override for a split-origin deployment, and the bearer from one `getAccessToken()` seam.
import { createConnectionsApi, sampleConnectionsApi, type ConnectionsApi } from "@locksmith/control-plane-client";

/** The console's sign-in session does not exist yet (sample-data console); sign-in (T1-1) replaces this. */
let accessToken: (() => string | undefined) | undefined;

/** The one seam for the bearer token. The page never stores or logs it. */
export function setAccessTokenSource(source: (() => string | undefined) | undefined) {
  accessToken = source;
}

const getAccessToken = (): string | undefined => accessToken?.();

type Env = { VITE_API_BASE_URL?: string; VITE_GATEWAY_BASE_URL?: string };

/**
 * The real API once the console has a session (or a build points at an API); the sample API until then,
 * so the sample-data console keeps working.
 */
export function consoleConnectionsApi(env: Env = import.meta.env as Env): ConnectionsApi {
  const live = Boolean(getAccessToken() || env.VITE_API_BASE_URL || env.VITE_GATEWAY_BASE_URL);
  if (!live) return sampleConnectionsApi();
  return createConnectionsApi(env.VITE_API_BASE_URL ?? "", env.VITE_GATEWAY_BASE_URL ?? "", getAccessToken);
}
