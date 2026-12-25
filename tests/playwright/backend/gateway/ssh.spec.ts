// An agent on a server over SSH, with the real parts end to end: `smith ssh` on the agent's side, the gateway that
// checks and signs the login, and an OpenSSH server that knows nothing of Locksmith.
import { expect, test } from "../../fixtures/agents";
import { canRunSshd, smithAs, startSshd, type Smith, type SshServer } from "../../fixtures/sshd";
import type { Agent, Secret, Workspace } from "../../fixtures/workspace";

test.skip(!canRunSshd, "needs Linux with openssh-server, and target/debug/smith");

let server: SshServer;
let key: string;
test.beforeAll(async () => {
  server = await startSshd();
  key = server.takeKey();
});
test.afterAll(() => server?.close());

const homes: Smith[] = [];
test.afterEach(() => homes.splice(0).forEach((h) => h.close()));

/** The server saved in a workspace, and an agent that may log in to it. */
async function saved(w: Workspace, spec: object = {}): Promise<{ secret: Secret; agent: Agent; binding: string }> {
  const secret = await w.secret("WEB_1", key);
  const { host, port, user, hostKey, publicKey } = server;
  const made = await w.call("POST", "/v1/gateway-bindings", {
    kind: "ssh",
    name: "web-1",
    spec: { secret_id: secret.id, host, port, user, host_key: hostKey, public_key: publicKey, ...spec },
  });
  expect(made.status(), await made.text()).toBe(201);
  return { secret, agent: await w.agent(secret), binding: ((await made.json()) as { id: string }).id };
}

function smith(agent: Agent, gateway: string): Smith {
  const s = smithAs(agent.token, gateway);
  homes.push(s);
  return s;
}

/** Waits until the gateway lists the server to the agent. */
const listed = (s: Smith) => expect.poll(() => s.run("ssh", "list").out, { timeout: 20_000 }).toContain("WEB_1");

test("an agent runs a command and copies a file on a server, without the key", async ({ workspace, gateways }) => {
  const { agent } = await saved(workspace);
  const s = smith(agent, gateways.a.url);
  await listed(s);

  const ran = s.run("ssh", "connect", "WEB_1", "--", "echo hello from $SSH_CONNECTION; exit 7");
  expect(ran.code, ran.err).toBe(7);
  expect(ran.out).toContain("hello from 127.0.0.1");

  // A script's own ssh and scp log in too, and nothing it can read holds the key.
  const script = `cd "$HOME" && echo copied > file && ssh WEB_1 echo by name && scp -q file "WEB_1:$HOME/there" \
    && cat there && ! grep -rqs "PRIVATE KEY" "$HOME" && ! env | grep -q "PRIVATE KEY"`;
  const own = s.run("ssh", "run", "--", "sh", "-c", script);
  expect(own.code, own.err).toBe(0);
  expect(own.out).toBe("by name\ncopied\n");
});

test("smith ssh refuses a server that is not the saved one", async ({ workspace, gateways }) => {
  // The address is right and the key logs in, but the server there is not the one that was saved. The gateway's own
  // check, for an agent that skips this one, is in services/gateway/src/ssh_sign_tests.rs.
  const other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
  const { agent } = await saved(workspace, { host_key: other });
  const s = smith(agent, gateways.a.url);
  await listed(s);
  const ran = s.run("ssh", "connect", "WEB_1", "--", "echo in");
  expect(ran.code).toBe(255);
  expect(ran.err).toContain("Host key verification failed");
  expect(ran.out).toBe("");
});

test("removing the server or the agent's access stops the next login", async ({ workspace, gateways }) => {
  const { secret, agent, binding } = await saved(workspace);
  const second = await workspace.agent(secret);
  const [one, two] = [smith(agent, gateways.a.url), smith(second, gateways.a.url)];
  await listed(one);
  await listed(two);
  const login = (s: Smith) => s.run("ssh", "connect", "WEB_1", "--", "echo in").out;
  expect(login(one)).toBe("in\n");

  const grant = `/v1/agents/${agent.id}/grants/${agent.grants[secret.name]}`;
  expect((await workspace.call("DELETE", grant)).ok()).toBe(true);
  await expect.poll(() => login(one), { timeout: 20_000 }).toBe("");
  expect(login(two)).toBe("in\n");

  expect((await workspace.call("DELETE", `/v1/gateway-bindings/${binding}`)).ok()).toBe(true);
  await expect.poll(() => login(two), { timeout: 20_000 }).toBe("");
});

test("a login that needs approval goes through once it is approved", async ({ workspace, gateways }) => {
  const { agent } = await saved(workspace);
  const limits = {
    v: 2,
    rules: [{ effect: "allow" }],
    git: "allow",
    databases: "approve",
    cloud: "allow",
    mcp: "rules",
  };
  const set = await workspace.call("PUT", `/v1/agents/${agent.id}/limits`, { limits });
  expect(set.status(), await set.text()).toBe(200);
  const s = smith(agent, gateways.a.url);
  await listed(s);
  const login = () => s.run("ssh", "connect", "WEB_1", "--", "echo in");
  await expect.poll(() => login().err, { timeout: 20_000 }).toContain("once it is approved");
  expect(login().out, "the command did not run").toBe("");

  const { items } = await (await workspace.call("GET", "/v1/agent-approvals?state=open")).json();
  expect(items, "asking again adds no second request").toHaveLength(1);
  const pass = { scope: "rule", minutes: 15 };
  const yes = await workspace.call("POST", `/v1/agent-approvals/${items[0].id}/approve`, pass);
  expect(yes.ok(), await yes.text()).toBe(true);
  await expect.poll(() => login().out, { timeout: 20_000 }).toBe("in\n");
});
