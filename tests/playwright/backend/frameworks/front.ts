// The gateway's public address in these tests: passes everything through and can end the agent's token early, so a test
// need not wait out its 15 minutes. The 401 is the gateway's own: an ended token reaches it as one it does not know.
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { newStoreKey, startGateway } from "../../fixtures/gateways";
import { DEV } from "../../stacks";

export const ISSUER = `${DEV.console}/v1/oauth`;

export type Front = {
  /** The MCP address an agent is given. */
  url: string;
  /** From now on every token used so far is refused. */
  endTokens: () => void;
  /** Tokens the agent has used and the gateway was asked about: more than before means it signed in again. */
  tokens: () => number;
  /** When set, sent on every request in place of what the client sends: for a client that cannot sign in. */
  signedInAs: (token: string) => void;
  close: () => Promise<void>;
};

export async function startFront(): Promise<Front> {
  const seen = new Set<string>();
  const ended = new Set<string>();
  let fixed: string | undefined;
  let gateway: { url: string; stop: () => Promise<void> } | undefined;
  const server = createServer((req, res) => {
    const headers = { ...req.headers };
    if (fixed) headers.authorization = `Bearer ${fixed}`;
    const sent = headers.authorization;
    if (sent && ended.has(sent)) headers.authorization = "Bearer ended";
    else if (sent) seen.add(sent);
    const up = request(new URL(req.url ?? "/", gateway!.url), { method: req.method, headers }, (r) => {
      res.writeHead(r.statusCode ?? 502, r.headers);
      r.pipe(res);
    });
    up.on("error", () => res.destroy());
    res.on("close", () => up.destroy());
    req.pipe(up);
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  gateway = await startGateway({
    storeKey: newStoreKey(),
    env: { LOCKSMITH_GATEWAY_PUBLIC_URL: origin, LOCKSMITH_GATEWAY_AUTHORIZATION_SERVER: ISSUER },
  });
  return {
    url: `${origin}/mcp`,
    endTokens: () => seen.forEach((t) => ended.add(t)),
    tokens: () => seen.size,
    signedInAs: (token) => (fixed = token),
    close: async () => {
      server.closeAllConnections();
      await new Promise((ok) => server.close(ok));
      await gateway?.stop();
    },
  };
}
