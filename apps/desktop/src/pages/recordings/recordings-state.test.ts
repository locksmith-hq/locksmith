import { expect, test } from "vitest";
import { activityOf, isAmong, isExposed, isIdle, secretsOf, stateOf, endOf, shortName } from "./recordings-state";

const clean = {
  ended: true,
  changed_at: null,
  cut_at: null,
  last_at: "2026-01-01T00:00:00Z",
  secret_reads: [],
  secret_tries: [],
  secret_blocks: [],
  secret_sent_to: [],
};
const counts = (more: object) => secretsOf({ ...clean, ...more }).map((x) => [x.kind, x.count]);

test("each amount says what came of the secrets, the worst first, and names them", () => {
  const all = secretsOf({
    ...clean,
    secret_sent_to: ["paste.example", "a.test"],
    secret_sent: [{ from: "/home/d/p/.env", to: ["paste.example", "a.test"] }],
    secret_reads: ["/home/d/p/.env", "/home/d/.aws/credentials", "/tmp/a"],
    secret_temporary: ["/tmp/a"],
    secret_tries: ["/etc/shadow"],
    secret_blocks: ["GITHUB_TOKEN"],
  });
  expect(all.map((x) => [x.kind, x.count, x.title])).toEqual([
    ["sent", 1, "1 secret sent out"],
    ["read", 3, "3 secrets read by the agent"],
    ["temporary", 1, "1 temporary file with secrets, deleted since"],
    ["denied", 1, "1 secret denied by the system"],
    ["blocked", 1, "1 secret blocked by Locksmith"],
  ]);
  expect(all[0]!.lines).toEqual([{ name: ".env", folder: "~/p", to: ["paste.example", "a.test"] }]);
  expect(all[1]!.lines).toEqual([
    { name: ".env", folder: "~/p" },
    { name: "~/.aws/credentials", folder: "" },
    { name: "a", folder: "/tmp" },
  ]);
  expect(all[4]!.lines).toEqual([{ name: "GITHUB_TOKEN", folder: "" }]);
});

test("a server that does not say how many secrets were sent is not made to say a number of them", () => {
  const [one] = secretsOf({ ...clean, secret_sent_to: ["paste.example", "a.test"] });
  expect(one).toMatchObject({ count: 2, title: "Secrets sent to 2 sites" });
  expect(one!.lines.map((l) => l.name)).toEqual(["paste.example", "a.test"]);
});

test("a file is named with its folder when that is what tells it", () => {
  const line = (path: string) => secretsOf({ ...clean, secret_reads: [path] })[0]!.lines[0];
  expect(line("C:\\Users\\d\\.ssh\\id_rsa")).toEqual({ name: ".ssh/id_rsa", folder: "C:\\Users\\d" });
  expect(line("/.env")).toEqual({ name: ".env", folder: "" });
});

test("a long path keeps its last folders, and a long name its beginning and its end", () => {
  const folder = "/private/var/folders/7g/T/tmp.iAJf0/packages/seal/src";
  expect(endOf(folder, 60)).toBe(folder);
  expect(endOf(folder, 20)).toBe("…/packages/seal/src");
  expect(endOf(folder, 19)).toBe("…/packages/seal/src");
  expect(endOf(folder, 18)).toBe("…/seal/src");
  expect(endOf("C:\\Users\\d\\shop\\api", 11)).toBe("…\\shop\\api");
  expect(endOf("/tmp/one-folder-with-a-long-name", 10)).toBe("…long-name");
  expect(shortName(".env")).toBe(".env");
  expect(shortName("production-payment-credentials.env.local", 20)).toBe("production-…nv.local");
});

test("a recording that cannot be trusted never looks clean", () => {
  expect(counts({})).toEqual([]);
  expect(counts({ changed_at: "2026-01-01T00:00:00Z" })).toEqual([["unknown", null]]);
  expect(counts({ cut_at: "2026-01-01T00:00:00Z" })).toEqual([["unknown", null]]);
  expect(counts({ cut_at: "2026-01-01T00:00:00Z", secret_reads: ["/p/.env"] })).toEqual([["read", 1]]);
});

test("a secret that was read or sent is out, one that was denied or blocked is not", () => {
  const is = (more: object) => isExposed({ ...clean, ...more });
  expect([is({ secret_reads: ["/p/.env"] }), is({ secret_sent_to: ["a.test"] })]).toEqual([true, true]);
  expect([is({}), is({ secret_tries: ["/etc/shadow"], secret_blocks: ["/p/.env"] })]).toEqual([false, false]);
});

test("whether an agent still works goes by its own events", () => {
  const now = Date.parse(clean.last_at) / 1000;
  const open = { ...clean, ended: false };
  expect(stateOf(open, now + 59)).toBe("recording");
  expect(stateOf(open, now + 5 * 60)).toBe("idle");
  expect(stateOf(open, now + 11 * 60)).toBe("cut");
  // On this computer the recorder knows whether it is open, and some agents say whether they work.
  const here = { ...open, open: true };
  expect(stateOf(here, now + 3600)).toBe("idle");
  expect(stateOf({ ...open, open: false }, now)).toBe("cut");
  expect(stateOf({ ...here, working: true }, now + 5 * 60)).toBe("recording");
  expect(stateOf({ ...here, working: true }, now + 31 * 60)).toBe("idle");
  expect(stateOf({ ...here, working: false }, now)).toBe("idle");
  // A busy Mac tells minutes later what it did, and nobody knows of the time since.
  const late = { ...here, behind: 5 * 60_000 };
  expect(stateOf(late, now + 5 * 60 + 20)).toBe("recording");
  // Without any news, that minute ends too.
  expect(stateOf(late, now + 6 * 60 + 1)).toBe("idle");
  expect(stateOf(clean, now)).toBe("complete");
});

test("the list says what came of a recording", () => {
  expect(activityOf({ files: 1, sites: 0 })).toBe("1 file changed");
  expect(activityOf({ files: 1200, sites: 2 })).toBe("1,200 files changed, 2 sites reached");
  expect(activityOf({ files: 1200, sites: 2 }, true)).toBe("1,200 files, 2 sites");
  expect(activityOf({ files: 0, sites: 0 })).toBe("No changes");
  expect(activityOf({ files: 1, sites: 0, commands: 1200 })).toBe("1,200 commands run, 1 file changed");
  expect(activityOf({ files: 0, sites: 0, commands: 1 }, true)).toBe("1 command");
});

test("an agent that is open, and that nobody wrote to, is folded", () => {
  const last_at = new Date().toISOString();
  const open = { ...clean, last_at, ended: false, open: true, working: false, calls: 0, files: 0, worked: 600_000 };
  expect(isIdle(open)).toBe(true);
  expect(isIdle({ ...open, conversation: { body: "a", count: 1 } })).toBe(false);
  expect(isIdle({ ...open, working: true })).toBe(false);
  expect(isIdle({ ...open, calls: 1 })).toBe(false);
});

test("what installed programs read is told apart, and one that read nothing is left out", () => {
  const no = { tries: [], blocks: [] };
  const [badge, ...rest] = secretsOf({
    ...clean,
    secret_others: [
      { by: "Shop", reads: ["/a/.env", "/b/.env"], ...no },
      { by: "job.sh", reads: ["/a/.env"], ...no },
      { by: "Quiet", reads: [], ...no },
    ],
  });
  expect(rest).toEqual([]);
  expect(badge).toMatchObject({ kind: "others", count: 2, title: "2 secrets used by programs the agent installed" });
  expect(badge!.lines.map((l) => [l.folder, l.note])).toEqual([
    ["/a", "read by Shop"],
    ["/b", "read by Shop"],
    ["/a", "read by job.sh"],
  ]);
});

test("a secret that was only refused to an installed program shows too, and such a recording is never folded", () => {
  const refused = {
    ...clean,
    calls: 0,
    files: 0,
    worked: 0,
    secret_others: [{ by: "job.sh", reads: [], tries: ["/etc/shadow"], blocks: [] }],
  };
  expect(secretsOf(refused)).toMatchObject([{ kind: "others", count: 1, lines: [{ note: "denied to job.sh" }] }]);
  expect(isIdle(refused)).toBe(false);
  expect(isIdle({ ...refused, secret_others: [] })).toBe(true);
  expect(isAmong(refused, ["Denied by system"])).toBe(true);
  expect(isAmong(refused, ["Read"])).toBe(false);

  const blocked = { ...refused, secret_others: [{ by: "job.sh", reads: [], tries: [], blocks: ["/p/.env"] }] };
  expect(secretsOf(blocked)).toMatchObject([{ kind: "others", count: 1, lines: [{ note: "blocked for job.sh" }] }]);
  expect(isIdle(blocked)).toBe(false);
  expect(isAmong(blocked, ["Blocked"])).toBe(true);
});
