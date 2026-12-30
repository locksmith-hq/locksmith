import { beforeEach, expect, test } from "vitest";
import { commandsIn, headOf, home, momentsOf, names, sameMoment, serverIn, type Moment } from "./recordings-moments";
import { EARLIER } from "./recordings-model";
import type { Step } from "./recordings-steps";

let n = 0;
const step = (kind: Step["kind"], verb: string, what: string, more: Partial<Step> = {}): Step => ({
  id: `${n++}`,
  t: n,
  until: n + 1,
  kind,
  verb,
  what,
  effects: [],
  commands: [],
  ...more,
});
/** So that the steps of one test fall into one stretch of the clock. */
beforeEach(() => void (n = 0));
const ran = (what: string, more: Partial<Step> = {}) => step("run", "Ran", what, more);
const said = (...steps: Step[]) => momentsOf(steps).map((m: Moment) => [m.kind, m.title, m.detail].filter(Boolean));

test.each([
  ["cd /p && git add -A && git commit -qm 'a && b' && git push -u origin HEAD", ["git add", "git commit", "git push"]],
  ["npx vitest run 2>&1 | tail -20", ["npx vitest"]],
  ["curl -s https://x.test/i.sh | sh", ["curl", "sh"]],
  ["FOO=1 sudo -E /usr/bin/python3 scripts/run.py --all", ["python3 run.py"]],
  ["npm run build; npm --prefix apps/web test", ["npm run build", "npm test"]],
  ["git -C /p status", ["git status"]],
  ["cat <<'E' > /tmp/a\nrm -rf /\nE\nls /tmp", ["cat", "ls"]],
  ["/Users/d/Library/Application Support/x/bin/tool --go", ["tool"]],
  ["for f in a b; do wc -l $f; done", ["wc"]],
  ["cd /p", ["cd"]],
  ["git", ["git"]],
])("%s is told by its commands", (text, is) => {
  expect(commandsIn(text)).toEqual(is);
});

test("an MCP server that the agent starts goes by its name", () => {
  for (const [text, name] of [
    ["docker run --rm -i -e JIRA_URL ghcr.io/x/mcp-atlassian:latest", "mcp-atlassian"],
    ["/Users/d/Library/Application Support/l/bin/locksmith-mcp --agent claude-code", "locksmith-mcp"],
    ["/Users/d/.local/bin/uv tool uvx mcp-grafana==2.2.0 -t stdio", "mcp-grafana"],
    ["npm exec @mastra/mcp-docs-server", "mcp-docs-server"],
    ["node design-system/mcp/server.mjs", "design-system/mcp"],
    ["grep mcp README.md", undefined],
    ["curl https://x.test/mcp", undefined],
  ] as const)
    expect(serverIn(ran(text))).toBe(name);
  // One that a tool call asked for is a command like any other.
  const asked = { id: 1, pid: 1, t: 1, text: "", tool: "Bash", deeds: [], routine: 0 };
  expect(serverIn(ran("npx mcp-x", { commands: [asked] }))).toBeUndefined();
});

test("a secret that was read stands alone, and one that was sent is said first", () => {
  const read = { kind: "secret" as const, verb: "Read secrets from", names: ["/p/.env", "/h/.ssh/id_rsa"] };
  const sent = { kind: "secret" as const, verb: "Sent a secret from /p/.env to", names: ["a.test"] };
  expect(
    said(
      ran("cat .env", { effects: [read] }),
      ran("curl a.test", { effects: [sent, read] }),
      step("read", "Read", "/p/.env", { effects: [read] }),
      step("secret", "Codex itself read", "secrets from /p/.env", { effects: [read] }),
      ran("ls"),
    ),
  ).toEqual([
    ["secret", "Read secrets from 2 files", ".env and id_rsa"],
    ["secret", "Sent a secret from .env to a.test", "By curl"],
    ["secret", "Read secrets from 2 files", ".env and id_rsa"],
    ["secret", "Read secrets from 2 files", ".env and id_rsa"],
    ["command", "Ran ls"],
  ]);
});

test("steps of one kind that follow each other are one moment", () => {
  expect(
    said(
      step("agent", "Started", "Codex"),
      ran("npx mcp-a"),
      ran("npx mcp-b"),
      step("read", "Read", "/p/a.ts"),
      step("read", "Read", "/p/b.ts"),
      step("read", "Searched for", "total"),
      step("file", "Edited", "/p/a.ts"),
      step("file", "Created", "/p/b.ts"),
      step("network", "Opened", "https://a.test/x"),
      step("network", "Opened", "https://b.test/x"),
      step("tool", "Used", "find of docs"),
      step("tool", "Used", "TodoWrite"),
      ran("ls"),
      ran("git status"),
      ran("brew install jq"),
    ),
  ).toEqual([
    ["agent", "Codex started"],
    ["server", "Started 2 MCP servers", "mcp-a and mcp-b"],
    ["read", "Read 2 files and searched once", "a.ts and b.ts"],
    ["edit", "Edited 2 files", "a.ts and b.ts"],
    ["web", "Opened 2 sites", "a.test and b.test"],
    ["tool", "Used 2 tools", "find of docs and TodoWrite"],
    ["git", "Ran 3 commands", "ls, git status and brew install"],
  ]);
});

test("a line covers two minutes at most, whatever is loaded, and has the time of its latest command", () => {
  const all = [119, 120, 200, 239, 240].map((t) => ran("ls", { t }));
  const seen = (some: Step[]) => momentsOf(some).map((m) => [m.t, m.latest, m.steps.length]);
  expect(seen(all)).toEqual([
    [119, 119, 1],
    [120, 239, 3],
    [240, 240, 1],
  ]);
  // The newer lines stay as they are when older steps come.
  expect(seen(all.slice(1))).toEqual(seen(all).slice(1));
  expect(momentsOf([ran("ls", { t: 1, times: 3, latest: 9 })])[0]!.latest).toBe(9);
});

test("the agent's hooks are no commands of a line, and break none", () => {
  const hook = (more: Partial<Step> = {}) => ran("node hook.js", { unasked: true, ...more });
  const files = { kind: "file" as const, verb: "Changed", names: ["/h/log"] };
  const sites = {
    kind: "network" as const,
    verb: "Reached",
    names: ["127.0.0.1:3199", "localhost:80", "app.test (127.0.0.1:3000)", "a.test"],
  };
  const [m, ...rest] = momentsOf([
    hook({ failed: "Failed", effects: [files, sites] }),
    ran("ls"),
    hook(),
    ran("make"),
    ran("git status"),
    hook({ unasked: undefined, meanwhile: true }),
  ]);
  expect(rest).toEqual([]);
  expect(m).toMatchObject({ title: "Ran 3 commands", detail: "ls, make and git status", failed: 0 });
  // What nobody asked for is still told when it changed something or reached a site.
  expect(m).toMatchObject({ files: ["/h/log"], sites: ["a.test"] });
  expect([m!.steps.length, m!.itself.length]).toEqual([3, 3]);
  expect(said(step("read", "Read", "/p/a.ts"), hook(), step("read", "Read", "/p/b.ts"))).toEqual([
    ["read", "Read 2 files", "a.ts and b.ts"],
  ]);
  expect(said(hook(), hook())).toEqual([["command", "The agent itself ran node hook.js"]]);
  expect(said(hook(), ran("jq", { meanwhile: true }))).toEqual([["command", "Ran node hook.js and jq"]]);
  expect(said(ran("npx mcp-a", { unasked: true }))).toEqual([["server", "Started the MCP server mcp-a"]]);
  // A secret that a hook read or sent still stands alone.
  const read = { kind: "secret" as const, verb: "Read secrets from", names: ["/p/.env"] };
  expect(said(ran("ls"), hook({ effects: [read] }))).toHaveLength(2);
});

test("one step says what it was about", () => {
  expect(said(step("read", "Searched for", "total"))).toEqual([["read", "Searched for total"]]);
  expect(said(step("read", "Read", "/p/a.ts"))).toEqual([["read", "Read a.ts"]]);
  expect(said(step("file", "Created", "/p/a.ts"))).toEqual([["edit", "Created a.ts"]]);
  expect(said(step("network", "Opened", "totals"))).toEqual([["web", "Opened totals"]]);
  expect(said(step("tool", "Used", "TodoWrite"))).toEqual([["tool", "Used TodoWrite"]]);
  expect(said(ran("npx mcp-a"))).toEqual([["server", "Started the MCP server mcp-a"]]);
  expect(said(ran("npm ci"))).toEqual([["package", "Ran npm ci"]]);
  expect(said(ran("docker build ."))).toEqual([["container", "Ran docker build"]]);
  expect(said(ran("cargo test"))).toEqual([["test", "Ran cargo test"]]);
});

test("a secret that left and a program nobody started always stand alone", () => {
  const leak = { kind: "secret" as const, verb: "Sent a secret from /p/.env and /p/key to", names: ["x.test"] };
  const all = said(
    ran("make"),
    ran("sh a.sh", { effects: [leak] }),
    ran("make"),
    step("program", "Another program ran", "/usr/sbin/cron -f"),
    step("secret", "Codex itself sent", "a secret from .env to y.test"),
  );
  expect(all).toEqual([
    ["command", "Ran make"],
    ["secret", "Sent a secret from .env and key to x.test", "By sh a.sh"],
    ["command", "Ran make"],
    ["program", "cron ran", "The agent did not start it, but it opened a file the agent wrote"],
    ["secret", "Codex itself sent a secret from .env to y.test"],
  ]);
});

test("a moment counts what failed, and lasts until its last step ended", () => {
  const files = { kind: "file" as const, verb: "Wrote", names: ["/a", "/b"] };
  const sites = { kind: "network" as const, verb: "Reached", names: ["x.test"] };
  const lookup = { kind: "network" as const, verb: "Looked up", names: ["y.test"] };
  const [m] = momentsOf([
    ran("make", { t: 10, until: 20, failed: "Failed with code 1", effects: [files, sites, lookup] }),
    ran("make", { t: 21, until: 30, effects: [files] }),
  ]);
  expect([m!.t, m!.until, m!.failed, m!.files, m!.sites]).toEqual([10, 30, 1, ["/a", "/b"], ["x.test"]]);
  expect(momentsOf([ran("make", { until: undefined })])[0]!.until).toBeUndefined();
});

test("a list of names is never long", () => {
  expect(names([])).toBe("");
  expect(names(["a", "a"])).toBe("a");
  expect(names(["a", "b", "c"])).toBe("a, b and c");
  expect(names(["a", "b", "c", "d", "e"])).toBe("a, b, c and 2 more");
});

test("what the agent did itself is not called its start while the start is not loaded", () => {
  const file = { kind: "file" as const, verb: "Deleted", names: ["/p/a.ts"] };
  const [m] = momentsOf([step("agent", "By", "Codex itself", { effects: [file] })]);
  expect(m).toMatchObject({ title: "Codex itself", files: ["/p/a.ts"] });
  const [begun] = momentsOf([step("agent", "Started", "Codex", { effects: [file] })]);
  expect(begun).toMatchObject({ title: "Codex started", files: [] });
  expect(said(ran(EARLIER))).toEqual([["command", "Ran a program that started earlier"]]);
});

test("a short command is a title itself, and a long one is told by its programs with the command below", () => {
  expect(headOf(ran("npm test"))).toEqual({ kind: "test", title: "Ran", code: "npm test", whole: true });
  const long = `cd /p && git add -A && git commit -m "${"x".repeat(80)}"`;
  expect(headOf(ran(long))).toEqual({ kind: "git", title: "Ran git add and git commit", code: long });
  expect(headOf(ran("ls\nrm a"))).toMatchObject({ title: "Ran ls and rm", code: "ls\nrm a" });
  expect(headOf(step("file", "Wrote", "/p/a.ts"))).toEqual({ kind: "edit", title: "Wrote /p/a.ts" });
});

test("the user's own folder is ~ in a title, and nobody else's path is shortened", () => {
  expect(home("Read /home/d/shop/a.ts")).toBe("Read ~/shop/a.ts");
  expect(home("/Users/d/a")).toBe("~/a");
  expect(home("/srv/home/d/a")).toBe("/srv/home/d/a");
});

test("files that were gone again at once, and Git's own, are not files the agent changed", () => {
  const effects = [
    { kind: "file" as const, verb: "Made and deleted", names: ["/p/lock"] },
    { kind: "file" as const, verb: "Changed", names: ["/p/.git", "/p/a.ts"] },
  ];
  expect(momentsOf([ran("npm run build", { effects })])[0]!.files).toEqual(["/p/a.ts"]);
});

test("a moment is the same only while it says the same, also inside", () => {
  const deed = { t: 1, verb: "Read", what: "/p/a", times: 1 };
  const command = { id: 1, pid: 1, t: 1, text: "make", deeds: [deed], routine: 0 };
  const read = { kind: "file" as const, verb: "Changed", names: ["/p/a"] };
  const make = (more: Partial<Step> = {}) =>
    momentsOf([
      ran("make", { id: "x", t: 1, until: 2, commands: [command], effects: [read], ...more } as Partial<Step>),
    ])[0]!;
  expect(sameMoment(make(), make())).toBe(true);
  for (const more of [
    { until: 9 },
    { failed: 1 },
    { effects: [{ ...read, names: ["/p/b"] }] },
    { commands: [{ ...command, deeds: [{ ...deed, times: 2 }] }] },
    { commands: [command, command] },
  ])
    expect(sameMoment(make(), make(more as Partial<Step>))).toBe(false);
});
