// What a story tells of files: read, changed, packed and saved.
import { expect, test } from "vitest";
import { agent, filesOf, row } from "./recordings-model.fixture";
import { because, count, parse, tell, type Row, whereIs } from "./recordings-model";
import { stepsOf } from "./recordings-steps";
import { answered, call } from "./recordings-model.calls.test";

test("secrets that every shell loads as it starts are no title of what ran in it", () => {
  const shell = (pid: number, text: string, path = "/h/jira.env", program = "zsh") => [
    row(1, "start", { child: pid }),
    row(pid, "args", { args: ["zsh", "-c", text] }),
    row(pid, "secret_read", { path, program }),
    row(pid, "end", { code: 0 }),
  ];
  const began = agent();
  const secretIn = (rows: Row[]) =>
    stepsOf(tell([began, ...rows]))
      .filter((s) => s.effects.some((e) => e.kind === "secret"))
      .map((s) => s.what);
  const three = [...shell(2, "git status"), ...shell(3, "ls"), ...shell(4, "npm test")];
  expect(secretIn(three)).toEqual([]);
  // Two may be chance.
  expect(secretIn(three.slice(0, 8))).toHaveLength(2);
  // One that names the file asked for it, and so did a program that is no shell.
  expect(secretIn([...three, ...shell(5, "source /h/jira.env")])).toHaveLength(1);
  expect(secretIn([...three, ...shell(6, "cat /h/j*", "/h/jira.env", "cat")])).toHaveLength(1);
});

test("a hook of ours is known where its name was taken for a secret", () => {
  const s = tell([
    agent(),
    row(1, "start", { child: 2 }),
    row(2, "args", { args: ["/x/[REDACTED]-agent-audit", "hook", "claude-code"] }),
    row(2, "call", { agent: "Codex", session: "s", id: "a", tool: "Bash", asks: ["ls"] }),
  ]);
  expect(s.commands.filter((c) => c.agent)).toHaveLength(1);
});

test("a line that is not one of a recording is counted, and an unknown kind is passed over", () => {
  const { rows: got, unread } = parse('{"t":1,"pid":1,"do":"later"}\nnot json\n{"t":"1"}\n\nnull');
  expect(got).toHaveLength(1);
  expect(unread).toBe(3);
  expect(tell(got, unread)).toMatchObject({ commands: [], unread: 3 });
});

test("a search that finds nothing has not failed, and devices and caches are no changed files", () => {
  const ran = (args: string[], code: number, pid: number) => [
    row(1, "start", { child: pid }),
    row(pid, "args", { args }),
    row(pid, "open_write", { path: "/dev/null" }),
    row(pid, "end", { code }),
  ];
  const s = tell([
    agent(),
    ...ran(["grep", "-r", "x", "."], 1, 2),
    ...ran(["git", "diff", "--quiet"], 1, 3),
    ...ran(["grep", "x", "gone"], 2, 4),
    ...ran(["npm", "test"], 1, 5),
    row(1, "open_write", { path: "/Users/d/Library/Caches/x" }),
    row(1, "open_write", { path: "/Users/d/shop/a.ts" }),
  ]);
  expect(s.commands.filter((c) => !c.agent).map((c) => c.failed)).toEqual([
    undefined,
    undefined,
    "Failed with code 2",
    "Failed with code 1",
  ]);
  expect(filesOf(s)).toBe(1);
});

test("each command has what it did itself, and the commands that led to it", () => {
  const s = tell([
    agent(),
    row(1, "start", { child: 2 }),
    row(2, "args", { args: ["sh", "x.sh"] }),
    row(2, "start", { child: 3 }),
    // Before it turns into another program, a new process is still its parent's.
    row(3, "read", { path: "/home/d/a" }),
    row(3, "args", { args: ["curl", "https://a.example"] }),
    row(3, "connect", { to: "1.2.3.4:443", proto: "tcp", host: "a.example" }),
    row(3, "end", { code: 7 }),
    row(2, "end", { code: 0 }),
    // The id is used again by another program.
    row(1, "start", { child: 3 }),
    row(3, "args", { args: ["ls"] }),
    row(3, "end", { code: 0, signal: 9 }),
  ]);
  expect(s.agent).toBe("Codex");
  const [codex, sh, curl, ls] = s.commands;
  expect(sh!.deeds.map((d) => d.what)).toEqual(["/home/d/a"]);
  expect(curl).toMatchObject({ failed: "Failed with code 7", deeds: [{ what: "a.example (1.2.3.4:443)" }] });
  expect(because(curl!)).toEqual([sh, codex]);
  expect(ls).toMatchObject({ failed: "Stopped by signal 9", parent: codex });
});

test("a program that becomes another one keeps the one that started it", () => {
  const s = tell([
    agent(),
    row(1, "start", { child: 2 }),
    row(2, "args", { args: ["env", "node"] }),
    row(2, "args", { args: ["node"] }),
  ]);
  expect(because(s.commands[2]!).map((c) => c.text)).toEqual(["Codex"]);
});

test("very many files are told as numbers, and those of the system and of packages that were read are only counted", () => {
  const path = "/home/d/p/node_modules";
  const s = tell([
    agent(),
    row(1, "many_files", { path, files: 1200, deleted: 3, other: 40, read: 7 }),
    row(1, "many_files", { path: "/home/d/.npm", deleted: 1 }),
    row(1, "many_files", { path: "/home/d/.cache", other: 2 }),
    row(1, "many_files", { path: "/usr", read: 5 }),
    row(1, "many_files", { path: "/home/d/p/src", read: 900 }),
  ]);
  expect(s.commands[0]!.routine).toBe(12);
  expect(s.commands[0]!.deeds.map((d) => `${d.verb} ${d.what}`)).toEqual([
    `Wrote 1,200 files, deleted 3 files and made 40 other changes in ${path}`,
    "Deleted 1 file in /home/d/.npm",
    "Made 2 other changes in /home/d/.cache",
    "Read 900 files in /home/d/p/src",
  ]);
});

test("the packed names stay with what counts them, also those of a row without numbers", () => {
  const s = tell([
    agent(),
    row(1, "many_files", { path: "/p/a", files: 2, read: 3, names: "one" }),
    row(1, "many_files", { path: "/p/a", names: "two" }),
    row(1, "many_files", { path: "/p/b", files: 1 }),
  ]);
  expect(s.commands[0]!.deeds.map((d) => [d.verb, d.listed])).toEqual([
    ["Read 3 files in", ["one", "two"]],
    ["Wrote 2 files in", ["one", "two"]],
    ["Wrote 1 file in", undefined],
  ]);
});

test("creating, writing and saving a file is one thing, and the same thing again is counted", () => {
  const path = "/home/d/a";
  const s = tell([
    agent(),
    row(1, "create", { path }),
    row(1, "open_write", { path }),
    row(1, "saved", { path, size: 5 }),
    row(1, "content", { of: "saved", name: path, bytes: 5, text: "hello" }),
    row(1, "read", { path: "/home/d/b" }),
    row(1, "read", { path: "/home/d/b" }),
    row(1, "read", { path: "/usr/lib/x.so" }),
  ]);
  expect(s.commands[0]).toMatchObject({
    routine: 1,
    deeds: [
      { verb: "Created", what: path, bytes: 5, text: "hello", times: 1 },
      { verb: "Read", what: "/home/d/b", times: 2 },
    ],
  });
});

test("a file written under another name first is that file", () => {
  const [path, from] = ["/home/d/a.py", "/home/d/a.py.tmp.12"];
  const s = tell([
    agent(),
    row(1, "args", { args: ["codex", "exec", "Write a.py"] }),
    call("1", "Write", [path]),
    row(1, "create", { path: from }),
    row(1, "saved", { path: from, size: 5 }),
    row(1, "content", { of: "saved", name: from, bytes: 5, text: "hello" }),
    row(1, "rename", { from, path }),
    row(1, "rename", { from: "/home/d/x", path }),
    answered("1", "Write"),
  ]);
  expect(s.commands[0]).toMatchObject({ agent: true, startedAs: "codex exec Write a.py", deeds: [] });
  expect(s.commands[1]!.deeds).toMatchObject([
    { verb: "Wrote", what: path, bytes: 5, text: "hello", times: 1 },
    { verb: "Renamed", what: `/home/d/x to ${path}` },
  ]);
});

test("a secret that was sent is kept with its file, beside other things sent to the same place", () => {
  const sent = (text: string, holds: string[] = []) =>
    row(1, "content", { of: "sent", name: "a.example", bytes: 9, text, holds });
  const s = tell([agent(), sent("one"), sent("two", ["/home/d/.env"])]);
  expect(s.commands[0]!.deeds).toMatchObject([{ text: "one" }, { text: "two", secretsOf: ["/home/d/.env"] }]);
  expect(count(s)).toEqual({ places: 1, secrets: 1, secretsRead: 0, secretsRefused: 0, secretsBlocked: 0 });
});

test("which secrets a file or what was sent had is told with their lines, also of a temporary file that is gone", () => {
  const secrets = [{ name: "DB_PASSWORD", kind: "", from: "/p/.env", line: 3 }, { kind: "github-pat" }, {}];
  const sent = (all: object[]) =>
    row(1, "content", { of: "sent", name: "a.example", bytes: 9, holds: ["/p/.env"], secrets: all });
  const s = tell([
    agent(),
    row(1, "content", { of: "saved", name: "/tmp/a", bytes: 9, text: "x" }),
    row(1, "left_secrets", { path: "/tmp/a", secrets: secrets.slice(0, 1) }),
    row(1, "left_secrets", { path: "/tmp/b", secrets: secrets.slice(1, 2) }),
    row(1, "delete", { path: "/tmp/b" }),
    sent(secrets.slice(0, 1)),
    sent(secrets),
  ]);
  const env = { name: "DB_PASSWORD", from: "/p/.env", line: 3 };
  expect(s.commands[0]!.deeds).toMatchObject([
    { verb: "Wrote", what: "/tmp/a", text: "x", held: [env] },
    { verb: "Wrote", what: "/tmp/b", held: [{ name: "github-pat" }] },
    { verb: "Deleted", what: "/tmp/b" },
    { verb: "Sent to", held: [env, { name: "github-pat" }, { name: "a secret" }] },
  ]);
  expect([env, { name: "x", line: 2 }, { name: "x" }].map(whereIs)).toEqual(["line 3 of /p/.env", "line 2", ""]);
});
