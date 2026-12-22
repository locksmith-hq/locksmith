// An agent as a framework runs one: an MCP client from the official SDK (@modelcontextprotocol/sdk) on the gateway's
// `/mcp`, and plain HTTP for the relay. Nothing here prints a token or a credential: a short-lived credential is a
// `Credential`, which prints as `lsst_<hidden>`, so no failed assertion or report can show a live one.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { inspect } from "node:util";
import type { Gateway } from "./gateways";
import type { Secret } from "./workspace";

/** A short-lived credential (`lsst_…`). `secret` is for sending it; everything else shows it hidden. */
export class Credential {
  constructor(readonly secret: string) {}
  toString = () => "lsst_<hidden>";
  toJSON = () => "lsst_<hidden>";
  [inspect.custom] = () => "lsst_<hidden>";
}

/** A tool call's outcome: its text and JSON payload, or the error code (`protocol:<n>` for a JSON-RPC error). */
export type Outcome =
  | { ok: true; text: string; payload: Record<string, unknown> }
  | { ok: false; code: string; why?: string };

/** The JSON object in a tool's text (Locksmith's errors read `Locksmith error: {…}`), if there is one. */
function jsonIn(text: string): Record<string, unknown> | undefined {
  try {
    return JSON.parse(text.slice(Math.max(text.indexOf("{"), 0)));
  } catch {
    return undefined;
  }
}

/** The agent's view of one gateway: what it can do with its token there. */
export class AgentClient {
  private client?: Client;

  constructor(
    readonly gateway: Gateway,
    /** The token, or how to get one, asked once on the first MCP call. */
    private readonly bearer: string | (() => Promise<string>),
    /** The MCP endpoint on the gateway: Smith MCP (`/mcp`) or a connected server (`/mcp/upstream/<slug>`). */
    private readonly path = "/mcp",
  ) {}

  private async token() {
    return typeof this.bearer === "string" ? this.bearer : this.bearer();
  }

  /** The SDK client, connected on first use (initialize, as every agent framework does). */
  async mcp(): Promise<Client> {
    if (this.client) return this.client;
    const token = await this.token();
    const transport = new StreamableHTTPClientTransport(new URL(`${this.gateway.url}${this.path}`), {
      requestInit: { headers: { authorization: `Bearer ${token}` } },
    });
    const client = new Client({ name: "e2e-agent", version: "1" });
    await client.connect(transport);
    return (this.client = client);
  }

  async tools(): Promise<string[]> {
    return (await (await this.mcp()).listTools()).tools.map((t) => t.name);
  }

  /** Each tool on one line: its name, its arguments (`?` marks an optional one) and what it does. */
  async catalog(): Promise<string> {
    const { tools } = await (await this.mcp()).listTools();
    return tools
      .map((t) => {
        const { properties = {}, required = [] } = t.inputSchema;
        const args = Object.keys(properties).map((a) => (required.includes(a) ? a : `${a}?`));
        return `${t.name}(${args.join(", ")}): ${(t.description ?? "").split(/(?<=\.)\s/)[0]?.slice(0, 140)}`;
      })
      .join("\n");
  }

  async call(name: string, args: Record<string, unknown>): Promise<Outcome> {
    try {
      const r = await (await this.mcp()).callTool({ name, arguments: args });
      const text = (r.content as { type: string; text?: string }[])
        .map((c) => c.text ?? "")
        .join("")
        .trim();
      const payload = (r.structuredContent ?? jsonIn(text) ?? {}) as { error?: { code?: string } };
      return r.isError ? { ok: false, code: payload.error?.code ?? "?", why: text } : { ok: true, text, payload };
    } catch (e) {
      if (e instanceof McpError) return { ok: false, code: `protocol:${e.code}`, why: e.message };
      throw e;
    }
  }

  /** `issue_short_lived_credential` for one secret (its public id). */
  async issue(secretId: string, ttlSecs: number): Promise<Credential | string> {
    const r = await this.call("issue_short_lived_credential", { secret_id: secretId, job: "e2e", ttl_secs: ttlSecs });
    return r.ok ? new Credential(String(r.payload.credential)) : r.code;
  }

  /**
   * The uuid `/v1/relay` takes for a secret this agent may use, by the secret or its name (from `GET /v1/grants`). Waits
   * up to 20 s for a grant just made: the gateway caches an agent's grants for a few seconds. Two keys may share a name
   * (two environments): then only the secret itself says which one.
   */
  async secretUuid(secret: string | Secret): Promise<string> {
    for (const end = Date.now() + 20_000; ;) {
      const r = await fetch(`${this.gateway.url}/v1/grants`, {
        headers: { authorization: `Bearer ${await this.token()}` },
      });
      if (!r.ok) throw new Error(`GET /v1/grants: ${r.status}`);
      const { grants } = (await r.json()) as {
        grants: { secret_id: string; public_id?: string; secret_name: string }[];
      };
      const found = grants.filter((g) =>
        typeof secret === "string" ? g.secret_name === secret : g.public_id === secret.id,
      );
      if (found.length > 1)
        throw new Error(`${found.length} granted keys are named ${String(secret)}: pass the secret`);
      if (found[0]) return found[0].secret_id;
      if (Date.now() > end) throw new Error(`no grant on ${typeof secret === "string" ? secret : secret.name}`);
      await new Promise((ok) => setTimeout(ok, 500));
    }
  }

  async close() {
    await this.client?.close();
  }
}

/** One relayed request with `bearer` (an agent token or a credential); the gateway's status. */
export async function relay(
  gateway: Gateway,
  bearer: string | Credential,
  secretUuid: string,
  url: string,
): Promise<number> {
  return (await relayed(gateway, bearer, secretUuid, url)).status;
}

/** One relayed request; the gateway's status and its body (the upstream's answer, as the agent gets it). `null` is the newest version. */
export async function relayed(
  gateway: Gateway,
  bearer: string | Credential,
  secretUuid: string,
  url: string,
  version: number | null = 1,
): Promise<{ status: number; body: string }> {
  const token = bearer instanceof Credential ? bearer.secret : bearer;
  const r = await fetch(`${gateway.url}/v1/relay`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ secret_id: secretUuid, version, method: "GET", url }),
  });
  return { status: r.status, body: await r.text() };
}
