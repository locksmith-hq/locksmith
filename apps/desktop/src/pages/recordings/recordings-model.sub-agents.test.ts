// Which sub-agent did what: told by the calls, whichever of an agent's two sources knows it.
import { expect, test } from "vitest";
import { figuresOf, stepsWith } from "./facts";
import { tell, type Row } from "./recordings-model";
import { answered, call, ran } from "./recordings-model.calls.test";
import { agent, row } from "./recordings-model.fixture";
import { momentsOf } from "./recordings-moments";
import { stepsOf } from "./recordings-steps";
import { tracesOf } from "./traces";
import { connectionsOf, pathOf } from "./path-layout";

const by = (id: string, kind = "") => ({ sub: { id, kind } });
const starts = (id: string, name = "", tool = "Agent") => call(id, tool, [], name ? { sub: { starts: name } } : {});
const told = (...rows: Row[]) => stepsOf(tell([agent(), ...rows])).filter((s) => s.kind !== "agent");
const subAgents = (steps: ReturnType<typeof told>) => figuresOf(steps, tracesOf(steps, "Codex"))[0]!;

test("a command that a sub-agent ran says so, with all that it led to", () => {
  const env = "/home/d/shop/.env";
  const steps = told(
    starts("a", "Explore"),
    call("b", "Bash", ["cat .env"], by("1", "Explore")),
    ...ran(2, 1, "cat", ".env"),
    row(2, "secret_read", { path: env, program: "cat" }),
    row(2, "connect", { to: "192.0.2.1:443", proto: "tcp", host: "docs.example" }),
    answered("b"),
    answered("a", "Agent"),
    call("c", "Bash", ["cat .env"]),
    ...ran(3, 1, "cat", ".env"),
    row(3, "secret_read", { path: env, program: "cat" }),
    answered("c"),
  );
  expect(steps.map((s) => [s.verb, s.what, s.sub?.name])).toEqual([
    ["Started", "sub-agent Explore", undefined],
    ["Ran", "cat .env", "Explore"],
    ["Ran", "cat .env", undefined],
  ]);
  // The same file, read by the agent itself too, is another finding and another way.
  const traces = tracesOf(steps, "Codex");
  expect(traces.map((t) => t.sub?.name)).toEqual([undefined, "Explore"]);
  const routes = traces.map((trace) => ({ id: trace.id, trace, name: ".env", place: "" }));
  const { nodes, columns } = pathOf(routes, connectionsOf(steps, traces, "Codex"));
  expect(nodes.filter((n) => n.kind === "subagent")).toMatchObject([{ title: "Explore", routes: [traces[1]!.id] }]);
  expect(nodes.filter((n) => n.kind === "command")).toHaveLength(2);
  expect(columns).toHaveLength(6);
  expect(pathOf(routes.slice(0, 1), []).columns).toHaveLength(5);
});

test("sub-agents are counted once each, with what they did, and can be shown alone", () => {
  const steps = told(
    starts("a", "Explore"),
    starts("b", "Explore"),
    starts("c", "reviewer"),
    call("d", "Bash", ["ls"], by("1", "Explore")),
    call("e", "Read", ["/w/a.ts"], by("2", "Explore")),
    call("f", "Bash", ["pwd"], by("1", "Explore")),
    call("g", "Bash", ["git status"]),
  );
  expect(subAgents(steps)).toMatchObject({
    kind: "subagents",
    label: "3 sub-agents",
    lines: [
      { name: "Explore 1", note: expect.stringContaining("2 tool calls") },
      { name: "Explore 2", note: "1 tool call, 1 file read" },
      // Started, and nothing says what it did.
      { name: "reviewer", note: "Started" },
    ],
  });
  expect(stepsWith("subagents", steps, []).map((s) => s.what)).not.toContain("Bash: git status");
  expect(stepsWith("subagents", steps, [])).toHaveLength(6);
});

test("sub-agents that work side by side each go on with their own line", () => {
  const read = (id: string, file: string, sub: string) => call(id, "Read", [file], by(sub, "Explore"));
  const steps = told(
    starts("a", "Explore"),
    starts("b", "Explore"),
    read("c", "/w/a.ts", "1"),
    read("d", "/w/b.ts", "2"),
    read("e", "/w/c.ts", "1"),
  );
  expect(momentsOf(steps).map((m) => [m.kind, m.title, m.sub?.name])).toEqual([
    ["subagent", "Started 2 sub-agents", undefined],
    ["read", "Read b.ts", "Explore 2"],
    ["read", "Read 2 files", "Explore 1"],
  ]);
});

test("an older recording, and an agent that names none, still tell that one was started", () => {
  expect(told(starts("a", "", "spawn_agent")).map((s) => [s.verb, s.what])).toEqual([["Started", "a sub-agent"]]);
  expect(momentsOf(told(starts("a", "", "Task")))[0]!.title).toBe("Started a sub-agent");
  expect(momentsOf(told(starts("a", "", "task"), starts("b", "", "task")))[0]!.detail).toBeUndefined();
  expect(subAgents(told(starts("a", "", "run_subagent"))).lines).toMatchObject([
    { name: "Sub-agent", note: "Started" },
  ]);
  // Its list of things to do is no sub-agent.
  expect(told(call("a", "TaskCreate", [])).map((s) => s.verb)).toEqual(["Used"]);
});

test("what the hook does not know is taken from the agent's own file, each call once", () => {
  // As Gemini CLI has it: the hooks have no ids and nothing of a sub-agent, and its file no name for it.
  const hook = (tool: string, asks: string[], more = {}) => call("", tool, asks, more);
  const log = (id: string, asks: string[], more = {}) =>
    call(id, "run_shell_command", asks, { source: "log", ...more });
  const steps = told(
    hook("invoke_agent", [], { sub: { starts: "generalist" } }),
    hook("run_shell_command", ["ls"]),
    log("1", ["ls"], by("own")),
    answered("", "run_shell_command"),
    answered("", "invoke_agent"),
    hook("run_shell_command", ["ls"]),
    log("2", ["ls"]),
    answered("", "run_shell_command"),
  );
  expect(steps.map((s) => s.sub?.name)).toEqual([undefined, "generalist", undefined]);
});

test("a name that only one source knows is used for all, and by id when there is one", () => {
  // As Codex has it: the hook calls it "default", its file by the task it was given.
  const steps = told(
    call("1", "Bash", ["ls"], by("x", "default")),
    call("2", "Bash", ["pwd"]),
    call("1", "exec", ["ls"], { source: "log", ...by("x", "count_products") }),
    call("2", "exec", ["pwd"], { source: "log", ...by("x", "count_products") }),
    call("3", "Bash", ["id"], by("y", "default")),
  );
  expect(steps.map((s) => s.sub?.name)).toEqual(["count_products", "count_products", "Sub-agent"]);
});
