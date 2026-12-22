// Setups worth keeping: configurations an exploration built and found useful, ready to use again in `--explore`
// (`await setups.<name>({ … })`) and in a check (the `kit` fixture of explore.ts). setups.spec.ts builds each one, so a
// saved setup can't go stale unseen.
//
// One configuration lives in one place. Before adding a setup: use one that is here; if it is almost right, give it an
// option; if it is a part of what you need, call it from yours. Only what is left is a new setup. A step two setups
// share belongs in `fixtures/workspace.ts`.
import { expect } from "@playwright/test";
import type { Outcome } from "../../fixtures/agent-client";
import type { Workspace } from "../../fixtures/workspace";
import type { Kit } from "./explore";

/**
 * `about` says what the setup is good for and names its options: it is what `--explore` lists. Every setup builds on
 * every target (stacks/target.ts); one that needs the fakes of this machine says so with `needs`.
 */
const setup = <F extends (kit: Kit, options?: never) => Promise<unknown>>(about: string, build: F, needs?: "mocks") =>
  Object.assign(build, { about, needs });

let n = 0;
const uniq = (label: string) => `${label}-${Date.now().toString(36)}-${++n}`;
/** What a hub tool made; throws with the tool's own words when it refused. */
const made = (o: Outcome) => {
  if (!o.ok) throw new Error(`hub MCP: ${o.code} ${o.why ?? ""}`);
  return o.payload as Record<string, string>;
};

const project = setup(
  "A new project, made through the hub MCP where there is one. Options: environments (names, default qa). Gives name, envs[name] to fill.",
  async <E extends string = "qa">(kit: Kit, { environments = ["qa" as E] }: { environments?: E[] } = {}) => {
    const name = uniq("setup");
    const project_id = kit.hub && made(await kit.hub.call("create_project", { name })).project_id;
    const envs = {} as Record<E, Workspace>;
    for (const e of environments) {
      if (kit.hub) made(await kit.hub.call("create_environment", { project_id, name: e }));
      envs[e] = await kit.ensure(name, e);
    }
    return { name, envs };
  },
);

const agentsOnKey = setup(
  "Agents that share one key bound to the fake outside service. Options: agents (how many, default 1), key (its name).",
  async (kit: Kit, { agents, key = "PAY_KEY" }: { agents?: number; key?: string } = {}) => {
    const { name, envs } = await project(kit);
    const made = await envs.qa.agentsOnKey(kit.upstream.origin, key, kit.value(), agents);
    // The gateway reads new bindings every few seconds: hand the setup over once the key works.
    await expect
      .poll(async () => (await kit.relay(made.agents[0]!, key, `${kit.upstream.origin}/`)).status, {
        timeout: 30_000,
        message: `the gateway relays with ${key}`,
      })
      .toBe(200);
    return { project: name, env: envs.qa, ...made };
  },
);

const connectedServer = setup(
  "An agent and a connected MCP server (Smith MCP). Options: reviewed (default true: agents see its read tool).",
  async (kit: Kit, { reviewed = true }: { reviewed?: boolean } = {}) => {
    const base = await agentsOnKey(kit);
    const server = await base.env.mcpServer(kit.mcpUpstream.url, await base.env.secret("MCP_KEY", kit.value()));
    const [agent] = base.agents;
    const tools = () => kit.as(agent!, server.slug).tools();
    // The gateway knows a new server within seconds, and looks at its tools when an agent lists them; only then can
    // they be reviewed.
    await expect(tools, "the gateway knows the server").toPass({ timeout: 30_000 });
    if (reviewed) {
      await base.env.toolRisk(server.id, "echo", "read");
      await expect.poll(tools, { timeout: 30_000 }).toContain("echo");
    }
    return { ...base, agent: agent!, server };
  },
  "mocks",
);

const sameKeyTwoEnvironments = setup(
  "One agent granted two keys of the same name, in environments a and b; only the one in a is bound.",
  async (kit: Kit) => {
    const { name, envs } = await project(kit, { environments: ["a", "b"] });
    const [a, b] = [await envs.a.secret("SAME_KEY", kit.value()), await envs.b.secret("SAME_KEY", kit.value())];
    await envs.a.httpBinding(a, kit.upstream.origin);
    return { project: name, envs, secrets: { a, b }, agent: await envs.a.agent(a, b) };
  },
);

export const setups = { project, agentsOnKey, connectedServer, sameKeyTwoEnvironments };
