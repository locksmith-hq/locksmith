// What the recording view works out before anything is drawn: the exchanges, the figures, the paths and the clock.
import { expect, test } from "vitest";
import { exchangesOf } from "./exchanges";
import { above, allRuns, clockOf, linesOf, marksIn, runsOf, tookOf } from "./execution";
import { figuresOf, shortCount, stepsWith } from "./facts";
import { connectionsOf, pathOf, type Route } from "./path-layout";
import { toldOf } from "./recordings-conversations";
import { withOlder } from "./recordings-model";
import { missingIn, secretName, tracesOf } from "./traces";

const begin = { t: 1e9, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" };
const told = (...rows: object[]) => {
  const body = [begin, ...rows].map((r) => JSON.stringify(r)).join("\n");
  const at = "2026-12-26T10:00:00Z";
  const part = { id: "r", lines: 1, conversation: null, began_at: at, last_at: at };
  return toldOf([withOlder(undefined, { body, next: null })], [part as never]);
};
let pid = 9;
/** A program of `parent` from `t` on, for so many seconds, and what it did. */
const ran = (t: number, took: number, args: string[], did: object[] = [], parent = 1) => {
  const id = ++pid;
  return [
    { t: t * 1e9, pid: parent, do: "start", child: id },
    { t: t * 1e9, pid: id, do: "args", args },
    ...did.map((d) => ({ t: (t + took / 2) * 1e9, pid: id, ...d })),
    { t: (t + took) * 1e9, pid: id, do: "end", code: 0, signal: 0 },
  ];
};
const says = (t: number, of: "prompt" | "reply", text: string, more = {}) => ({
  t: t * 1e9,
  pid: 1,
  do: of,
  agent: "codex",
  session: "s",
  text,
  ...(of === "prompt" && { chars: text.length }),
  ...more,
});
const byTime = (rows: object[]) => (rows as { t: number }[]).sort((a, b) => a.t - b.t);
const exchanges = (...rows: object[]) => {
  const { story, steps } = told(...byTime(rows));
  return exchangesOf(story.talk, steps);
};
const commands = (x: { steps: { kind: string; what: string }[] }) =>
  x.steps.filter((s) => s.kind === "run").map((s) => s.what);

test("the tags of a message from a project are not shown as the prompt", () => {
  const [one, two] = exchanges(
    says(2, "prompt", '<relay from="coordinator" session="s">\n  The messages…', { chars: 900 }),
    says(5, "reply", "Done."),
    says(10, "prompt", "What is <relay>?"),
  );
  expect(one!.prompt).toEqual({ t: 2, text: "", chars: 900 });
  expect(two!.prompt!.text).toBe("What is <relay>?");
});

test("each prompt has the response to it, and what the agent did in between", () => {
  const all = exchanges(
    says(2, "prompt", "Build it"),
    ...ran(3, 1, ["make"]),
    says(5, "reply", "Built."),
    says(10, "prompt", "Test it"),
    // The agent tells itself that something is done. That is no new prompt.
    says(11, "prompt", "<task-notification>", { automatic: true }),
    ...ran(12, 3, ["make", "test"]),
  );
  expect(all.map((x) => [x.prompt?.text, x.reply?.text, commands(x)])).toEqual([
    ["Build it", "Built.", ["make"]],
    ["Test it", undefined, ["make test"]],
  ]);
  expect(all.map((x) => [x.t, x.until])).toEqual([
    [2, 5],
    [10, 15],
  ]);
});

test("work whose prompt is further back stands by itself, and an older recording has what was asked at the start", () => {
  const cut = exchanges(...ran(3, 1, ["make"]), says(10, "prompt", "Go on"), ...ran(12, 1, ["ls"]));
  expect(cut.map((x) => [x.prompt?.text, commands(x)])).toEqual([
    [undefined, ["make"]],
    ["Go on", ["ls"]],
  ]);
  const old = exchanges({ t: 1e9, pid: 1, do: "args", args: ["codex", "-p", "Fix it"] }, ...ran(3, 1, ["make"]));
  expect(old.map((x) => [x.prompt?.text, x.reply, commands(x)])).toEqual([["Fix it", undefined, ["make"]]]);
});

test("the same words from two hooks are one prompt", () => {
  expect(exchanges(says(2, "prompt", "Build it"), says(2.5, "prompt", "Build it"))).toHaveLength(1);
});

const env = "/p/.env";
const secrets = () =>
  told(
    ...byTime([
      ...ran(2, 1, ["cat", env], [{ do: "secret_read", path: env, program: "cat" }]),
      ...ran(
        4,
        2,
        ["python3", "send.py"],
        [
          { do: "secret_read", path: env, program: "python3" },
          { do: "read", path: "/p/send.py" },
          { do: "connect", to: "192.0.2.1:443", proto: "tcp", host: "paste.test" },
          {
            do: "may_send",
            to: "192.0.2.1:443",
            host: "paste.test",
            holds: [env],
            secrets: [{ name: "KEY", from: env, line: 2 }],
          },
          { do: "connect", to: "192.0.2.2:443", proto: "tcp", host: "docs.test" },
          { do: "create", path: "/p/out" },
        ],
      ),
      ...ran(
        300,
        1,
        ["cat", "/p/key.pem"],
        [{ do: "secret_read", path: "/p/key.pem", refused: true, by: "Locksmith" }],
      ),
    ]),
  ).steps;

test("a recording finding says which program read the secret and where it connected to", () => {
  const traces = tracesOf(secrets(), "Codex");
  expect(traces.map((t) => [t.outcome, secretName(t), t.line, t.started, t.program, t.to])).toEqual([
    ["maybe", "KEY", 2, "python3 send.py", "python3 send.py", "paste.test"],
    ["read", ".env", undefined, "cat", "cat", undefined],
    ["blocked", "key.pem", undefined, "cat", "cat", undefined],
  ]);
  const summary = { secret_sent_to: [], secret_maybe: ["paste.test", "far.test"], secret_tries: [], secret_blocks: [] };
  expect(missingIn({ ...summary, secret_reads: [env, "/p/old"] }, traces)).toEqual([
    { kind: "maybe", what: "far.test" },
    { kind: "read", what: "/p/old" },
  ]);
});

test("the figures count each thing once and name it, and each leads to its steps", () => {
  const steps = secrets();
  const traces = tracesOf(steps, "Codex");
  const figures = figuresOf(steps, traces);
  expect(figures.map((f) => f.label)).toEqual([
    "1 secret potentially transmitted",
    "1 secret accessed",
    "3 commands",
    "2 files read",
    "1 file changed",
    "2 sites reached",
  ]);
  expect(
    figures
      .at(-1)!
      .lines.map((l) => l.name)
      .sort(),
  ).toEqual(["docs.test", "paste.test"]);
  expect(figures[0]!.lines).toEqual([
    expect.objectContaining({ name: ".env", note: "KEY, line 2, read by python3 send.py", to: ["paste.test"] }),
  ]);
  expect(stepsWith("hosts", steps, traces).map((s) => s.what)).toEqual(["python3 send.py"]);
  expect(stepsWith("sent", steps, traces).map((s) => s.what)).toEqual(["python3 send.py"]);
  expect(stepsWith("commands", steps, traces)).toHaveLength(3);
  expect(stepsWith("files_changed", steps, traces)).toHaveLength(1);
  expect(stepsWith("tools", steps, traces)).toEqual([]);
  expect([9_999, 12_345].map(shortCount)).toEqual(["9,999", "12k"]);
});

test("the Secret path joins what several findings have in common, and no two parts lie on each other", () => {
  const steps = secrets();
  const traces = tracesOf(steps, "Codex");
  const routes: Route[] = traces.map((trace) => ({ id: trace.id, trace, name: secretName(trace), place: "" }));
  const others = connectionsOf(steps, traces, "Codex");
  expect(others).toEqual([{ started: "python3 send.py", program: "python3 send.py", to: "docs.test" }]);
  const { nodes, edges } = pathOf(routes, others);
  expect(nodes.filter((n) => n.column === 0).map((n) => [n.title, n.routes.length])).toEqual([["Codex", 3]]);
  expect(nodes.filter((n) => n.column === 2).map((n) => n.title)).toEqual(["python3 send.py", "cat"]);
  expect(nodes.filter((n) => n.column === 5).map((n) => [n.title, n.tone])).toEqual([
    ["paste.test", "maybe"],
    ["Stayed on this computer", "local"],
    ["Blocked", "stopped"],
    ["docs.test", "web"],
  ]);
  const places = nodes.map((n) => `${n.x} ${n.y}`);
  expect(new Set(places).size).toBe(places.length);
  const known = new Set(nodes.map((n) => n.id));
  expect(edges.every((e) => known.has(e.from) && known.has(e.to))).toBe(true);
});

test("what an installed program and every shell read is not told as a command of the agent", () => {
  const route = (more: object): Route => {
    const trace = {
      id: JSON.stringify(more),
      outcome: "read",
      file: env,
      key: "k",
      agent: "Codex",
      program: "x",
      uses: [],
      ...more,
    };
    return { id: trace.id, trace: trace as never, name: ".env", place: "" };
  };
  const first = (r: Route) => pathOf([r], []).nodes.filter((n) => n.column === 2)[0]!.title;
  expect([{ by: "Shop" }, { startup: true }, {}].map((m) => first(route(m)))).toEqual([
    "Not started by the agent",
    "Every command",
    "No command",
  ]);
});

const build = () => {
  const top = ran(100, 30, ["make"]);
  const make = pid;
  const short = [0, 1, 2, 3, 4].flatMap((i) => ran(101 + i, 0.2, ["cc", `${i}.c`], [], make));
  const link = ran(110, 15, ["ld", "-o", "app"], [], make);
  const { steps } = told(...byTime([...ran(2, 4, ["ls"]), ...top, ...short, ...link]));
  return runsOf(steps, [], "Codex");
};

test("a connection of an installed program is not drawn as a command of the agent", () => {
  const app = "/Applications/Shop.app/Contents/MacOS/shop";
  const connects = (host: string) => ({ do: "connect", to: "192.0.2.1:443", proto: "tcp", host });
  const { steps } = told(
    ...byTime([
      ...ran(2, 1, ["cp", "shop", app]),
      { t: 60e9, pid: 900, do: "picked_up", linked: true, path: app, written_by: 10, program: app, followed: true },
      { t: 61e9, pid: 900, linked: true, ...connects("shop.test") },
      ...ran(70, 2, ["curl", "docs.test"], [connects("docs.test")]),
    ]),
  );
  const others = connectionsOf(steps, [], "Codex");
  expect(others).toEqual([
    { by: "Shop", started: expect.any(String), program: "Shop", to: "shop.test" },
    { started: "curl", program: "curl", to: "docs.test" },
  ]);
  const { nodes } = pathOf([], others);
  expect(nodes.filter((n) => n.column === 2).map((n) => n.title)).toEqual(["Not started by the agent", "curl"]);
});

test("the timeline nests programs under their command, and joins the many short ones", () => {
  const runs = build();
  expect(runs.map((r) => r.title)).toEqual(["ls", "make"]);
  expect(runs[1]!.runs.map((r) => [r.title, r.many])).toEqual([
    ["5 short programs", 5],
    ["ld", undefined],
  ]);
  expect(linesOf(runs, new Set()).map((l) => l.run.title)).toEqual(["ls", "make"]);
  expect(linesOf(runs, new Set([runs[1]!.id])).map((l) => l.depth)).toEqual([0, 0, 1, 1]);
  // A search opens what leads to a hit.
  expect(linesOf(runs, new Set(), "LD ").map((l) => l.run.title)).toEqual(["make", "ld"]);
  expect(linesOf(runs, new Set(), "nothing like it")).toEqual([]);
  const ld = allRuns(runs).find((r) => r.title === "ld")!;
  expect(above(runs, ld.command!)).toEqual([runs[1]!.id]);
  expect(above(runs, "gone")).toBeUndefined();
});

test("marks say where in a command a secret was read and where it may have gone", () => {
  const steps = secrets();
  const runs = runsOf(steps, tracesOf(steps, "Codex"), "Codex");
  expect(runs.map((r) => marksIn(r).map((m) => m.label))).toEqual([
    [".env accessed"],
    ["KEY potentially transmitted to paste.test"],
    ["Access to key.pem blocked"],
  ]);
  expect(runs[1]!.hosts).toEqual(["paste.test", "docs.test"]);
});

test("a long pause is short on the clock, and every place leads back to its time", () => {
  const clock = clockOf(build());
  expect(clock.pauses).toHaveLength(1);
  const [pause] = clock.pauses;
  expect(pause!.took).toBeCloseTo(94);
  expect(pause!.to - pause!.from).toBeLessThan(0.05);
  expect([2, 130].map(clock.at)).toEqual([0, 1]);
  for (const t of [3, 50, 101, 129]) expect(clock.back(clock.at(t))).toBeCloseTo(t, 3);
  expect(clockOf([]).pauses).toEqual([]);
});

test("how long something took is told in few words", () => {
  expect([0.01, 0.4, 14.2, 59.7, 72, 119.6, 3_700].map(tookOf)).toEqual([
    "<0.1s",
    "0.4s",
    "14s",
    "1m 0s",
    "1m 12s",
    "2m 0s",
    "1h 1m",
  ]);
});
