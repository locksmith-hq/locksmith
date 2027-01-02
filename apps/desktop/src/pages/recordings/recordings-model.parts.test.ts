// Long recordings, loaded in parts or still going on.
import { expect, test } from "vitest";
import { agent, filesOf, recording, row } from "./recordings-model.fixture";
import { EARLIER, routine, storyOf, tell, type Row, withNewer, withOlder, withoutOldest } from "./recordings-model";
import { call, ran, shown } from "./recordings-model.calls.test";
import { stateOf } from "./recordings-state";
import { stepsOf } from "./recordings-steps";

test("a command with very many actions is no problem", () => {
  const files = () => Array.from({ length: 140_000 }, (_, i) => row(3, "delete", { path: `/home/d/${i}` }));
  const wrapped = "source /home/d/.claude/shell-snapshots/a.sh && eval 'rm -rf d' < /dev/null";
  const s = tell([
    agent(),
    call("1", "Bash", ["rm -rf d"]),
    ...ran(2, 1, "bash", "-c", wrapped),
    ...ran(3, 2, "rm", "-rf", "d"),
    ...files(),
  ]);
  expect(shown(s)[1]!.deeds).toHaveLength(140_000);
});

test("secrets the system hands to programs are never called system files", () => {
  for (const p of ["/run/secrets/db", "/proc/1/environ", "/etc/ssl/private/a.key", "/home/d/.cache/huggingface/token"])
    expect(routine(p), p).toBe(false);
});

test("the state says what is known: changed first, then its end, then how long it has been quiet", () => {
  const now = Date.parse("2026-12-25T09:00:00Z") / 1000;
  expect(stateOf(recording({ changed_at: "2026-12-25T08:59:00Z" }), now)).toBe("changed");
  expect(stateOf(recording({ cut_at: "2026-12-25T08:59:00Z" }), now)).toBe("stopped");
  expect(stateOf(recording(), now)).toBe("complete");
  expect(stateOf(recording({ ended: false }), Date.parse(recording().last_at) / 1000)).toBe("recording");
  expect(stateOf(recording({ ended: false }), now)).toBe("idle");
  expect(stateOf(recording({ ended: false }), now + 3600)).toBe("cut");
});

test("with only the end loaded, what cannot be known yet is not claimed", () => {
  const first = [
    agent(),
    row(1, "call", { session: "s", id: "1", tool: "Bash", asks: ["make"] }),
    row(1, "start", { child: 2 }),
    row(2, "args", { args: ["make"] }),
  ];
  // Between the two: not loaded at first.
  const between = [row(1, "answer", { session: "s", id: "1", tool: "Bash" })];
  const last = [
    row(7, "open_write", { path: "/p/a" }),
    row(1, "start", { child: 8 }),
    row(8, "args", { args: ["rm", "b"] }),
    row(8, "delete", { path: "/p/b" }),
  ];
  const text = (rows: Row[]) => rows.map((r) => JSON.stringify(r)).join("\n");
  const end = withOlder(undefined, { body: text(last), next: 4, start: { body: text(first) } });
  const story = storyOf(end);
  const steps = stepsOf(story);
  expect(story.since).toBe(last[0]!.t / 1e9);
  expect(steps.map((s) => s.what)).toEqual([EARLIER, "rm b"]);
  expect(steps.some((s) => s.unasked)).toBe(false);
  expect(filesOf(story)).toBe(2);
  // The same step keeps its id as older ones come, so it stays open.
  const whole = storyOf(withOlder(end, { body: text([...first, ...between]), next: null }));
  expect(whole.since).toBeUndefined();
  expect(stepsOf(whole).map((s) => s.id)).toContain(steps[1]!.id);
});

test("what is written later goes on where the end was", () => {
  const line = (n: number) => `{"t":${n},"pid":1,"do":"exit"}\n`;
  const had = withOlder(withOlder(undefined, { body: line(3), next: 7, end: 9 }), { body: line(2), next: 3, end: 7 });
  const all = withNewer(had, { body: `${line(4)}nonsense\n`, next: null, end: 12 });
  expect(all.rows.map((r) => r.t)).toEqual([2, 3, 4]);
  expect(all).toMatchObject({ next: 3, end: 12, unread: 1 });
});

test("a recording that goes on from another knows whose the actions are that came late from before it", () => {
  const at = (t: number, r: Row): Row => ({ ...r, t });
  const s = tell([
    at(9e9, agent()),
    at(5e9, row(7, "picked_up", { path: "/Shop.app/shop", written_by: 1, program: "/Shop.app/shop", followed: true })),
    at(6e9, row(7, "secret_read", { path: "/p/.env", program: "shop" })),
  ]);
  expect(s.from).toBe(5);
  expect(s.commands).toHaveLength(2);
  expect(s.commands[1]).toMatchObject({ through: "/Shop.app/shop", deeds: [{ what: "/p/.env" }] });
});

test("a call without an answer ends when the next one of its session began, if that one was answered", () => {
  const call = (id: string, session = "s") =>
    row(1, "call", { session, id, tool: "Bash", asks: [`make ${id}`], source: "log" });
  const rows = [
    agent(),
    call("a"),
    call("b"),
    call("other", "u"),
    call("c"),
    row(1, "answer", { session: "s", id: "c", tool: "Bash", source: "log" }),
  ];
  const until = Object.fromEntries(tell(rows).commands.map((c) => [c.call, c.until]));
  expect(until.b).toBeCloseTo(rows[4]!.t / 1e9, 1);
  expect(until.c).toBeCloseTo(rows[5]!.t / 1e9, 1);
  // What followed these was not answered itself, or is of another session.
  expect([until.a, until.other]).toEqual([undefined, undefined]);
});

test("what ran during a long call is that call's, after shorter ones have come and gone", () => {
  const told = (what: string, id: string, asks: string) =>
    row(1, what, { session: "s", id, tool: "Bash", asks: [asks], source: "log" });
  const rows = [agent(), told("call", "long", "/p/late")];
  for (let i = 0; i < 20; i++) rows.push(told("call", `${i}`, `/p/${i}`), told("answer", `${i}`, ""));
  rows.push(row(1, "open_write", { path: "/p/late" }), row(1, "open_write", { path: "/p/3" }));
  rows.push(told("answer", "long", ""));
  const { commands } = tell(rows);
  expect(commands.find((c) => c.call === "long")!.deeds.map((d) => d.what)).toEqual(["/p/late"]);
  // The call that named this one was over.
  expect(commands.find((c) => c.call === "3")!.deeds).toEqual([]);
});

test("the oldest pages can go, and come back as they were", () => {
  const line = (n: number) => `{"t":${n},"pid":1,"do":"exit"}\n`;
  const first = `{"t":1,"pid":1,"do":"recording","agent":"Codex"}\nnonsense\n`;
  let had = withOlder(undefined, { body: first, next: null, end: 2 });
  had = withNewer(had, { body: line(2), next: 3, end: 3 });
  had = withNewer(had, { body: "", next: null, end: 3 });
  const all = withNewer(had, { body: line(3), next: null, end: 4 });
  const less = withoutOldest(all, 2);
  expect(less.rows.map((r) => r.t)).toEqual([3]);
  expect(less).toMatchObject({ next: 3, end: 4, unread: 0 });
  expect(storyOf(less)).toMatchObject({ agent: "Codex", since: 3e-9 });
  const back = withOlder(withOlder(less, { body: line(2), next: 2 }), { body: first, next: null });
  expect(back).toMatchObject({ rows: all.rows, next: null, end: 4, unread: 1 });
  expect(storyOf(back)).toEqual(storyOf(all));
});
