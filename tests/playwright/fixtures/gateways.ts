// Agent gateways a test starts itself, configured like the hosted one: the shared gateway (`LOCKSMITH_GATEWAY_ORG_MODE=
// token`, the workspace taken from the agent's token) with the stack's Valkey as the store of short-lived credentials.
// Two differences from the cloud, both for the local mocks: it may reach 127.0.0.1 (LOCKSMITH_INSTALL=single is what
// allows LOCKSMITH_GATEWAY_INTERNAL_HOSTS in token mode), and on Linux it trusts the mocks' CA through SSL_CERT_FILE.
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createWriteStream, existsSync, mkdirSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { DEV, GATEWAY_ENV, MOCK_TLS } from "../stacks";

export type Gateway = { url: string; stop: () => Promise<void> };

export type GatewayOptions = {
  /** The store key (HMAC and sealing key of the store). Gateways of one deployment share it. */
  storeKey: string;
  /** Settings to add or override (an empty value removes one). */
  env?: Record<string, string>;
};

/** A key for the store, unique to its caller: another deployment sharing the same Valkey. */
export const newStoreKey = () => randomBytes(32).toString("hex");

const logs = new URL("../../../target/e2e-agents/", import.meta.url).pathname;

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
  const { port } = s.address() as AddressInfo;
  await new Promise((ok) => s.close(ok));
  return port;
}

/** Starts a gateway on a free port and waits until it is ready (at most 30 s). */
export async function startGateway({ storeKey, env: extra = {} }: GatewayOptions): Promise<Gateway> {
  if (!existsSync(GATEWAY_ENV.bin))
    throw new Error(`no gateway at ${GATEWAY_ENV.bin}: cargo build -p ls-gateway (scripts/e2e-agents.sh does)`);
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const { bin, ...base } = GATEWAY_ENV;
  const bundle = `${MOCK_TLS}/bundle.pem`;
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    ...base,
    ...(process.platform === "linux" && existsSync(bundle) ? { SSL_CERT_FILE: bundle } : {}),
    LOCKSMITH_GATEWAY_BIND: `127.0.0.1:${port}`,
    LOCKSMITH_GATEWAY_ORG_MODE: "token",
    LOCKSMITH_CONTROL_PLANE_URL: DEV.api,
    LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL: `redis://${DEV.valkey.host}:${DEV.valkey.port}`,
    LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY: storeKey,
    LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS: `127.0.0.1:${port}`,
    LOCKSMITH_GATEWAY_MCP_STATELESS: "true",
    LOCKSMITH_INSTALL: "single",
    LOCKSMITH_GATEWAY_INTERNAL_HOSTS: "127.0.0.1",
    ...extra,
  };
  for (const [k, v] of Object.entries(env)) if (v === "") delete env[k];
  mkdirSync(logs, { recursive: true });
  const out = createWriteStream(`${logs}gateway-${port}.log`);
  const child: ChildProcess = spawn(bin, [], { env, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout?.pipe(out);
  child.stderr?.pipe(out);
  const exited = new Promise<void>((ok) => child.once("exit", () => ok()));
  const stop = async () => {
    if (child.exitCode === null) child.kill();
    await exited;
  };
  for (const end = Date.now() + 30_000; Date.now() < end;) {
    if (child.exitCode !== null) break;
    const ok = await fetch(`${url}/readyz`).then(
      (r) => r.ok,
      () => false,
    );
    if (ok) return { url, stop };
    await new Promise((r) => setTimeout(r, 250));
  }
  await stop();
  throw new Error(`the gateway on ${url} did not become ready: see target/e2e-agents/gateway-${port}.log`);
}
