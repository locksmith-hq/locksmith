// The command the console shows after New agent: `smith login --agent`, with this install's two addresses filled in.
// The access key never goes on the command line (it would land in shell history): smith asks for it, or reads
// LOCKSMITH_ENROLLMENT_SECRET in CI.
import { setting } from "./runtimeSettings";

/** Shown when the console does not know the gateway's address. */
export const GATEWAY_PLACEHOLDER = "<gateway address>";

/** An absolute address for a setting that may be relative to this origin ("/" means here). No trailing slash. */
const absolute = (raw: string | undefined, here: string): string | undefined => {
  if (!raw) return undefined;
  try {
    return new URL(raw, here).href.replace(/\/+$/, "");
  } catch {
    return undefined;
  }
};

/** The control plane's and the gateway's addresses as an agent reaches them. */
export function agentAddresses(
  here: string = location.href,
  read: (name: "VITE_API_URL" | "VITE_GATEWAY_URL") => string | undefined = setting,
): { controlPlane: string; gateway: string } {
  return {
    controlPlane: absolute(read("VITE_API_URL") ?? "/", here) ?? new URL(here).origin,
    gateway: absolute(read("VITE_GATEWAY_URL"), here) ?? GATEWAY_PLACEHOLDER,
  };
}

/**
 * The install's two MCP addresses: the Hub MCP (the server's `/mcp`, `LOCKSMITH_MCP_RESOURCE_URL`) and the Agent MCP
 * (the gateway's `/mcp`). `undefined` when this install has not set that one up, so the console never shows an
 * address that serves nothing.
 */
export function mcpAddresses(
  here: string = location.href,
  read: (name: "VITE_API_URL" | "VITE_GATEWAY_URL" | "VITE_HUB_MCP_URL") => string | undefined = setting,
): { hub: string | undefined; agent: string | undefined } {
  const { gateway } = agentAddresses(here, read);
  return {
    hub: absolute(read("VITE_HUB_MCP_URL"), here),
    agent: gateway === GATEWAY_PLACEHOLDER ? undefined : `${gateway}/mcp`,
  };
}

/** `smith login --agent` for these addresses, one flag per line. */
export const agentLoginCommand = ({ controlPlane, gateway }: { controlPlane: string; gateway: string }) =>
  ["smith login --agent", `  --control-plane-url ${controlPlane}`, `  --gateway-url ${gateway}`].join(" \\\n");

/** Where `smith` is downloaded: each release has a binary per platform and a signed manifest of their hashes. */
export const SMITH_RELEASES = "https://github.com/locksmith-hq/locksmith/releases";
