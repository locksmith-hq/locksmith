// The console's settings. A cloud build bakes them in at build time (`VITE_*`). A self-hosted build
// (`VITE_RUNTIME_CONFIG=1`, the image's console) has none baked in and reads them once, before anything else, from
// `/config.json`, which the server it comes from writes for its install. A value baked in always wins, so a build
// with a pinned seal verifying key never takes one from the server.

/** The settings `/config.json` may carry, by the build-time name each one stands in for. */
const runtimeNames = {
  VITE_API_URL: "apiUrl",
  VITE_OIDC_ISSUER: "oidcIssuer",
  VITE_OIDC_CLIENT_ID: "oidcClientId",
  VITE_OIDC_RESOURCE: "oidcResource",
  VITE_OIDC_SIGNUP: "oidcSignup",
  VITE_OIDC_COOKIE_SESSION: "oidcCookieSession",
  VITE_SEAL_VERIFYING_KEY: "sealVerifyingKey",
  VITE_SINGLE_WORKSPACE: "singleWorkspace",
  VITE_GATEWAY_URL: "gatewayUrl",
  VITE_HUB_MCP_URL: "hubMcpUrl",
  VITE_PUBLIC_API_URL: "publicApiUrl",
  VITE_OIDC_PROVIDERS: "oidcProviders",
  VITE_FAVICONS: "favicons",
} as const;

type SettingName = keyof typeof runtimeNames;

let runtime: Partial<Record<SettingName, string>> = {};

/** True when this build reads its settings from the server. */
const readsRuntimeSettings = (env: Record<string, unknown> = import.meta.env) => env["VITE_RUNTIME_CONFIG"] === "1";

/**
 * Reads `/config.json` when this build asks for it; does nothing otherwise. Throws when the file cannot be read, so the
 * console never opens on sample data in place of the install's own.
 */
export async function loadSettings(
  fetcher: typeof fetch = globalThis.fetch.bind(globalThis),
  env: Record<string, unknown> = import.meta.env,
): Promise<void> {
  if (!readsRuntimeSettings(env)) return;
  let body: unknown;
  try {
    const res = await fetcher("/config.json", { cache: "no-store", headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(String(res.status));
    body = await res.json();
  } catch {
    throw new Error("The console could not read its settings from this server (/config.json).");
  }
  const read: Partial<Record<SettingName, string>> = {};
  if (body && typeof body === "object") {
    for (const [name, key] of Object.entries(runtimeNames) as [SettingName, string][]) {
      const v = (body as Record<string, unknown>)[key];
      if (typeof v === "string" && v !== "") read[name] = v;
    }
  }
  runtime = read;
}

/** A self-hosted install with one workspace: no bill, no region, and only the sign-in ways it set up. */
export const selfHosted = (env: Record<string, unknown> = import.meta.env) =>
  setting("VITE_SINGLE_WORKSPACE", env) === "1";

/** What the console calls a shared workspace: a self-hosted install has one workspace, never an "organization". */
export const orgNoun = () => (selfHosted() ? "workspace" : "organization");

/** A setting: the build-time value when there is one, otherwise the server's. Undefined when neither has it. */
export function setting(name: SettingName, env: Record<string, unknown> = import.meta.env): string | undefined {
  const built = env[name];
  if (typeof built === "string" && built !== "") return built;
  return runtime[name];
}
