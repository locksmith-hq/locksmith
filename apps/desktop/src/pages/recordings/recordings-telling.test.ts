// A recording that goes on is told by its new lines only, and says the same as when all of it is told at once.
import { expect, test, vi } from "vitest";
import { ready, toldOf, type Part } from "./recordings-conversations";
import { settled, storyOf, tell, withNewer, withOlder, type Loaded, type Row } from "./recordings-model";
import { folderOf, stepsOf } from "./recordings-steps";

const S = 1e9;
const HOOK = "/opt/locksmith-agent-audit hook claude";

/** Numbers that look random and are the same each time. */
const random = (seed: number) => () => (seed = (seed * 48271) % 2147483647) / 2147483647;

/** An agent at work for about `n` tool calls, each some seconds after the one before. */
function work(n: number, seed: number): Row[] {
  const next = random(seed);
  const rows: Row[] = [
    { t: 1000 * S, pid: 1, do: "recording", agent: "Claude Code", platform: "macos", folder: "/w/shop" },
    { t: 1000 * S + 1, pid: 1, do: "args", args: ["claude", "-p", "make it round"] },
    { t: 1000 * S + 2, pid: 1, do: "session", session: "s1" },
  ];
  let t = 1000 * S + 3;
  let pid = 10;
  const put = (pid: number, row: object) => rows.push({ t: (t += 1 + Math.floor(next() * S)), pid, ...row } as Row);
  const hook = (row: object) => {
    const p = pid++;
    put(1, { do: "start", child: p });
    put(p, { do: "args", args: HOOK.split(" ") });
    put(p, { agent: "claude", session: "s1", ...row });
    put(p, { do: "end", code: 0 });
  };
  for (let i = 0; i < n; i++) {
    const [id, sort] = [`c${i}`, next()];
    const file = `/w/shop/src/f${Math.floor(next() * 9)}.ts`;
    if (sort < 0.3) {
      hook({ do: "call", id, tool: "Edit", asks: [file] });
      put(1, { do: "open_write", path: file });
      put(1, { do: "content", of: "saved", name: file, bytes: 9, text: `text ${i}` });
    } else {
      const asks = next() < 0.5 ? "npm test" : `make t${i}`;
      hook({ do: "call", id, tool: "Bash", asks: [asks] });
      const [shell, child] = [pid++, pid++];
      put(1, { do: "start", child: shell });
      put(shell, { do: "args", args: ["bash", "-c", asks] });
      put(shell, { do: "start", child });
      put(child, { do: "args", args: asks.split(" ") });
      put(child, { do: "read", path: `/w/shop/${next() < 0.2 ? ".env" : `r${i % 7}`}` });
      if (sort > 0.8)
        put(child, { do: "secret_read", path: "/w/shop/.env", program: next() < 0.5 ? "/bin/bash" : "node" });
      if (sort > 0.9) put(child, { do: "connect", to: "192.0.2.1:443", host: "api.test" });
      put(child, { do: "create", path: `${file}.tmp` });
      put(child, { do: "rename", from: `${file}.tmp`, path: file });
      put(child, { do: "end", code: Math.floor(next() * 3) });
      // Some go on after their shell is over.
      if (sort < 0.5) put(shell, { do: "end", code: 0 });
    }
    // Some calls are refused, and nobody answers them.
    if (next() < 0.9) hook({ do: "answer", id, tool: "", ok: next() < 0.9 });
  }
  return rows;
}

const body = (rows: Row[]) => rows.map((r) => `${JSON.stringify(r)}\n`).join("");
const opened = (rows: Row[], more: Partial<Loaded> = {}): Loaded => ({
  ...withOlder(undefined, { body: body(rows), next: null, end: rows.length }),
  ...more,
});

/** Goes on from the first `begin` lines in parts, and compares with all at once after each. */
async function goesOn(rows: Row[], begin: number, seed: number, since?: number) {
  const next = random(seed);
  const more = since === undefined ? {} : { next: 5, start: rows.slice(0, 3) };
  const all = since === undefined ? rows : rows.slice(since);
  let l = opened(all.slice(0, begin), more);
  expect(storyOf(l)).toEqual(fresh(l));
  for (let at = begin; at < all.length;) {
    const to = at + 1 + Math.floor(next() * 40);
    l = withNewer(l, { body: body(all.slice(at, to)), next: null, end: to });
    if (next() < 0.5) await settled(l);
    const story = storyOf(l);
    expect(story).toEqual(fresh(l));
    expect(stepsOf(story)).toEqual(stepsOf(fresh(l)));
    at = to;
  }
  return l;
}
const fresh = (l: Loaded) =>
  l.next === null
    ? tell(l.rows, l.unread)
    : tell([...l.start, ...l.rows], l.unread, (l.rows.find((r) => r.t > 0)?.t ?? Infinity) / S);

test.each([1, 2, 3, 4, 5, 6])("what goes on says the same as all of it at once (%i)", async (seed) => {
  await goesOn(work(40, seed), 1 + seed * 30, seed);
});

test("so does one whose beginning is not loaded", async () => {
  for (const seed of [11, 12, 13]) await goesOn(work(40, seed), 60, seed, 90);
});

test("lines that come late take their place, however late", async () => {
  for (const seed of [21, 22, 23]) {
    const [rows, next] = [work(40, seed), random(seed)];
    // The agent's own file says some things seconds later, and a few come after minutes.
    for (let n = 0; n < 30; n++) {
      const from = 60 + Math.floor(next() * (rows.length - 60));
      const [row] = rows.splice(from, 1);
      rows.splice(Math.min(rows.length, from + Math.floor(next() * (n < 25 ? 9 : 200))), 0, row!);
    }
    await goesOn(rows, 50, seed);
  }
});

test("a file that got its name long ago can still be told of under the other one", () => {
  const at = (t: number, row: object) => ({ t: t * S, pid: 1, ...row }) as Row;
  const saved = (t: number, text: string) => at(t, { do: "content", of: "saved", name: "/w/a.tmp", bytes: 1, text });
  const settledLong = [
    at(1000, { do: "recording", agent: "Codex", platform: "linux" }),
    at(1001, { do: "args", args: ["codex"] }),
    at(1002, { do: "create", path: "/w/a.tmp" }),
    at(1003, { do: "rename", from: "/w/a.tmp", path: "/w/a" }),
    at(1100, { do: "read", path: "/w/b" }),
  ];
  let l = opened(settledLong);
  storyOf(l);
  // What comes second happened a moment before.
  for (const row of [saved(1102, "X"), saved(1101, "W")]) {
    l = withNewer(l, { body: body([row]), next: null, end: 0 });
    expect(storyOf(l)).toEqual(fresh(l));
  }
});

test("when another source knows more of the calls, all of them are taken from there", async () => {
  const rows = work(30, 31);
  const log = rows
    .filter((r) => r.do === "call" || r.do === "answer")
    .map((r) => ({ ...r, t: r.t + 1, pid: 1, source: "log" }));
  // The file of the session is found late, with all there was, and one that no hook told of.
  const t = rows.at(-1)!.t;
  rows.push(...log, {
    t: t + S,
    pid: 1,
    do: "call",
    agent: "claude",
    session: "s1",
    id: "more",
    tool: "Read",
    asks: ["/w/x"],
    source: "log",
  });
  // An answer of an agent that nothing told of a call before.
  rows.push({ t: t + 2 * S, pid: 1, do: "answer", agent: "codex", session: "s2", id: "z", source: "log" });
  rows.push({ t: t + 90 * S, pid: 1, do: "read", path: "/w/shop/a" });
  rows.push({ t: t + 200 * S, pid: 1, do: "read", path: "/w/shop/b" });
  rows.push({ t: t + 201 * S, pid: 1, do: "call", agent: "codex", session: "s2", id: "y", tool: "Bash", asks: ["ls"] });
  const l = await goesOn(rows, 40, 31);
  expect(storyOf(l).sources).toContain("log");
});

test("an update reads its own lines and those of the last minute, and none of the rest", async () => {
  const rows = work(200, 41);
  const l = opened(rows.slice(0, -5));
  let read = 0;
  // Counts whoever looks at what a line did.
  l.rows = l.rows.map((r) => {
    const did = r.do;
    return Object.defineProperty({ ...r }, "do", { enumerable: true, get: () => (read++, did) });
  });
  storyOf(l);
  expect(read).toBeGreaterThan(rows.length);
  const recent = l.rows.filter((r) => r.t > rows.at(-6)!.t - 60 * S).length;
  read = 0;
  const next = withNewer(l, { body: body(rows.slice(-5)), next: null, end: rows.length });
  storyOf(next);
  expect(recent).toBeLessThan(rows.length / 10);
  // A line is looked at a few times.
  expect(read).toBeLessThan(recent * 8);
});

test("a long recording is told in parts, and the page finds it ready", async () => {
  const l = opened(work(300, 51));
  const runs = [{ id: "a", conversation: null } as Part];
  // A clock on which every look takes longer than a part may.
  let now = 0;
  const clock = vi.spyOn(performance, "now").mockImplementation(() => (now += 5));
  const pause = vi.fn(async () => {});
  const read = [l];
  await ready(read, runs, pause);
  clock.mockRestore();
  expect(pause.mock.calls.length).toBeGreaterThan(3);
  const told = toldOf(read, runs);
  expect(toldOf(read, runs)).toBe(told);
  expect(told.steps).toEqual(stepsOf(tell(l.rows)));
});

test("the folder of the project is found among many files, on Windows too", () => {
  const step = (what: string, names: string[] = []) => ({
    id: what,
    t: 1,
    kind: "file" as const,
    verb: "Wrote",
    what,
    effects: [{ kind: "file" as const, verb: "Wrote", names }],
    commands: [],
  });
  expect(folderOf([step("/w/shop/a.ts", ["/w/shop/src/b.ts", "/w/shop/src/c.ts"]), step("/etc/hosts")])).toBe(
    "/w/shop/src/",
  );
  expect(folderOf([step("/w/shop/a.ts", ["/w/shop/src/b.ts"]), step("/tmp/x"), step("name")])).toBe("/w/shop/");
  expect(folderOf([step("C:\\w\\shop\\a.ts", ["C:\\w\\shop\\b.ts"])])).toBe("C:\\w\\shop\\");
  expect(folderOf([step("/a.ts")])).toBe("");
});
