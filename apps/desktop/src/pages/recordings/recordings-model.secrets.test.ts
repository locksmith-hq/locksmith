// What a story tells of secrets, and in which words.
import { expect, test } from "vitest";
import { count, plain, routine, tell, type Row } from "./recordings-model";
import { agent, filesOf, row } from "./recordings-model.fixture";
import { find, stepsOf } from "./recordings-steps";
import { answered, call, ran } from "./recordings-model.calls.test";

test("an older recording does not call it a secret that Chrome asked Google for the time", () => {
  const asked = "GET /time/1/current?cup2key=9:[REDACTED]&cup2hreq=[REDACTED] HTTP/1.1\r\nHost: clients2.google.com";
  const secrets = (name: string, text: string, more = {}) =>
    count(tell([agent(), row(1, "content", { of: "sent", name, bytes: 9, text, holds: ["/p/.env"], ...more })]))
      .secrets;
  const google = "clients2.google.com:80 (192.0.2.1)";
  expect(secrets(google, asked)).toBe(0);
  expect(secrets(google, asked, { t: 1_798_675_200e9 })).toBe(1);
  expect(secrets(google, `${asked}\r\nCookie: [REDACTED]`)).toBe(1);
  expect(secrets(google, `${asked}…`)).toBe(1);
  expect(secrets("a.example:80", asked)).toBe(1);
});

test("reading a file with secrets marks the read itself, and a refused try is told too", () => {
  const env = "/home/d/.env";
  const s = tell([
    agent(),
    row(1, "read", { path: env }),
    row(1, "secret_read", { path: env, program: "codex" }),
    // The line of the read itself was lost.
    row(1, "secret_read", { path: "/home/d/key.pem", program: "codex" }),
    row(1, "secret_read", { path: "/etc/shadow", program: "codex", refused: true }),
    row(1, "secret_read", { path: "/etc/shadow", program: "codex", refused: true }),
  ]);
  expect(s.commands[0]!.deeds).toMatchObject([
    { verb: "Read", what: env, times: 1, secret: "read" },
    { verb: "Read", what: "/home/d/key.pem", secret: "read" },
    { verb: "Tried to read", what: "/etc/shadow", times: 2, secret: "refused" },
  ]);
  expect(count(s)).toMatchObject({ secrets: 0, secretsRead: 2, secretsRefused: 1 });
  const steps = stepsOf(s);
  expect(steps.map((x) => `${x.kind}: ${x.verb} ${x.what}`)).toEqual([
    "agent: Started Codex",
    `secret: Codex itself read secrets from ${env} and /home/d/key.pem`,
    "secret: Codex itself tried to read secrets from /etc/shadow",
  ]);
  // Said once, not again as something the agent read as it started.
  expect(steps[0]!.effects).toEqual([]);
  expect(find(steps, "secret", "shadow")).toHaveLength(1);
});

test("what Locksmith blocked is told as blocked, never as a read or a try", () => {
  const s = tell([
    agent(),
    row(1, "secret_read", { path: "/home/d/.env", refused: true, by: "Locksmith" }),
    row(1, "secret_read", { path: "the GitHub token", refused: true, by: "Locksmith" }),
    row(1, "read", { path: "/home/d/key.pem" }),
    row(1, "secret_read", { path: "/home/d/key.pem", program: "codex" }),
  ]);
  expect(count(s)).toMatchObject({ secretsRead: 1, secretsRefused: 0, secretsBlocked: 2 });
  const steps = stepsOf(s);
  expect(steps.map((x) => `${x.kind}: ${x.verb} ${x.what}`)).toEqual([
    "agent: Started Codex",
    "secret: Codex was blocked from reading /home/d/.env and the GitHub token",
    "secret: Codex itself read secrets from /home/d/key.pem",
  ]);
  expect(steps[1]!.effects).toMatchObject([{ kind: "secret", verb: "Blocked from reading" }]);
});

test("housekeeping that read secrets is never left out", () => {
  const own = "/home/d/.claude/other-token";
  const s = tell([
    agent(),
    ...ran(2, 1, "node", "helper.js"),
    row(2, "read", { path: own }),
    row(2, "secret_read", { path: own, program: "node" }),
    call("1", "Read", ["/home/d/.env"]),
    row(1, "read", { path: "/home/d/.env" }),
    row(1, "secret_read", { path: "/home/d/.env", program: "codex" }),
    answered("1", "Read"),
  ]);
  const steps = stepsOf(s);
  expect(steps.map((x) => [x.what, ...x.effects.map((e) => `${e.verb} ${e.names.join()}`)])).toEqual([
    ["Codex"],
    ["node helper.js", `Read secrets from ${own}`],
    ["/home/d/.env", "Read secrets from /home/d/.env"],
  ]);
});

test("every kind of action reads as words", () => {
  const s = tell([
    agent(),
    row(1, "delete", { path: "/a" }),
    row(1, "rename", { from: "/a", path: "/b" }),
    row(1, "mkdir", { path: "/c" }),
    row(1, "rmdir", { path: "/c" }),
    row(1, "symlink", { path: "/d" }),
    row(1, "mknod", { path: "/e" }),
    row(1, "change", { path: "/f", what: ["mode", "owner"] }),
    row(1, "send", { to: "1.1.1.1:53", proto: "udp" }),
    row(1, "listen", { to: "0.0.0.0:80", proto: "tcp" }),
    row(1, "lookup", { name: "a.example" }),
    row(1, "signal", { target: 9, signal: 15 }),
    row(1, "connect", { to: "unix:/run/x", proto: "unix" }),
    row(1, "send", { to: "unix:/run/x", proto: "unix" }),
  ]);
  expect(s.commands[0]!.deeds.map((d) => `${d.verb} ${d.what}`)).toEqual([
    "Deleted /a",
    "Renamed /a to /b",
    "Created folder /c",
    "Deleted folder /c",
    "Linked /d",
    "Created device /e",
    "Changed /f (mode, owner)",
    "Sent to 1.1.1.1:53",
    "Listened on 0.0.0.0:80",
    "Looked up a.example",
    "Signaled process 9 (signal 15)",
  ]);
  expect(count(s).places).toBe(1);
  expect(filesOf(s)).toBe(5);
});

test("a program that opened a file the agent wrote is told apart, and lost actions are counted once", () => {
  const s = tell([
    agent(),
    row(8, "picked_up", { path: "/home/d/job.sh", written_by: 1, program: "cron", followed: true }),
    row(9, "picked_up", { path: "/home/d/job.sh", written_by: 1, program: "less", followed: false }),
    row(8, "delete", { path: "/home/d/x" }),
    row(1, "gap", { lost: 3 }),
    row(1, "gap", { lost: 4 }),
    row(0, "summary", { rows: 6, lost: 7 }),
  ]);
  expect(s.commands[1]).toMatchObject({ text: "cron", through: "/home/d/job.sh", parent: s.commands[0] });
  expect(s.commands).toHaveLength(2);
  expect(s.lost).toBe(7);
});

test("what a server has of a recording says how much stays on the computer, and a program told later is known", () => {
  const s = tell([
    agent(),
    row(0, "stays", { lines: 40, after: "a" }),
    row(1, "secret_read", { path: "/p/.env", program: "codex" }),
    row(1, "start", { child: 8, again: 4 }),
    row(8, "args", { args: ["node", "server.js"], again: 5 }),
    row(0, "stays", { lines: 2, after: "b" }),
    row(8, "secret_read", { path: "/p/key.pem", program: "node" }),
  ]);
  expect(s.elsewhere).toBe(42);
  expect(s.commands.map((c) => c.text)).toContain("node server.js");
  expect(s.unread).toBe(0);
});

test("our own app's search for keys is one line, with no secret read", () => {
  const app = "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop";
  const at = (when: number, r: Row): Row => ({ ...r, t: when * 1e9 });
  const read = at(3, row(8, "read", { path: "/home/d/web/.env" }));
  const opened = tell([
    at(1, agent()),
    at(2, row(8, "picked_up", { path: app, written_by: 1, program: app, followed: true })),
    at(2, row(8, "ours", { path: app })),
    read,
  ]);
  const started = tell([
    at(1, agent()),
    at(1, row(1, "start", { child: 8 })),
    at(2, row(8, "program", { path: app })),
    at(2, row(8, "ours", { path: app })),
    at(2, row(8, "args", { args: [app] })),
    read,
  ]);
  const goesOn = tell([at(1, agent()), at(2, row(8, "ours", { path: app })), read]);
  const shell = tell([
    at(1, agent()),
    at(1, row(1, "start", { child: 7 })),
    at(1.5, row(7, "args", { args: ["bash", "-c", `${app} &`] })),
    at(1.5, row(7, "start", { child: 8 })),
    at(2, row(8, "program", { path: app })),
    at(2, row(8, "ours", { path: app })),
    at(2, row(8, "args", { args: [app] })),
    read,
  ]);
  expect(stepsOf(shell).map((x) => [x.verb, x.effects.length])).toEqual([
    ["Started", 0],
    ["Ran", 0],
    ["Locksmith", 0],
  ]);
  for (const s of [opened, started, goesOn]) {
    const lines = stepsOf(s).map((x) => `${x.verb} ${x.what}`);
    expect(lines).toEqual(["Started Codex", "Locksmith looked for keys left in files on this computer"]);
    expect(s.commands.flatMap((c) => c.deeds).some((d) => d.secret)).toBe(false);
  }
});

test("the agent's words cannot hide or turn around what is shown", () => {
  expect(plain("a\u202eb\u200bc\u0007d\ne")).toBe("a\ufffdb\ufffdc\ufffdd\ne");
});

test("system and package files are routine on every system, the person's are not", () => {
  for (const p of ["/usr/lib/a", "/home/d/x/node_modules/y/z", "C:\\Windows\\System32\\a.dll", "/etc/ssl/openssl.cnf"])
    expect(routine(p), p).toBe(true);
  for (const p of ["/Users/d/Library/pnpm/store/v10/files/0/a", "/home/d/go/pkg/mod/a.go", "/home/d/.m2/repository/a"])
    expect(routine(p), p).toBe(true);
  for (const p of ["/home/d/usr/lib/a", "/etc/passwd", "C:\\Users\\d\\a"]) expect(routine(p), p).toBe(false);
});
