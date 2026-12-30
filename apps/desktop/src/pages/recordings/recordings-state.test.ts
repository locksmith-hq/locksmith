import { expect, test } from "vitest";
import { activityOf, isAmong, isExposed, isIdle, secretsOf, stateOf } from "./recordings-state";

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
const labels = (more: object) => secretsOf({ ...clean, ...more }).map((x) => x.label);

test("each amount says what came of the secrets, the worst first, and its tooltip names them", () => {
  const all = secretsOf({
    ...clean,
    secret_sent_to: ["paste.example"],
    secret_sent: ["/p/.env"],
    secret_reads: ["/p/.env", "/home/d/.aws/credentials", "/tmp/a"],
    secret_temporary: ["/tmp/a"],
    secret_tries: ["/etc/shadow"],
    secret_blocks: ["GITHUB_TOKEN"],
  });
  expect(all.map((x) => x.label)).toEqual(["1 sent out", "3 read", "1 temporary", "1 denied", "1 blocked"]);
  expect(all.slice(0, 3).map((x) => x.title)).toEqual([
    ".env sent to: paste.example",
    "Read by the agent: .env, .aws/credentials, a",
    "Temporary files, deleted since: a",
  ]);
});

test("a server that does not say how many secrets were sent is not made to say a number", () => {
  const [one] = secretsOf({ ...clean, secret_sent_to: ["paste.example", "a.test"] });
  expect(one).toMatchObject({ label: "sent to 2 sites", title: "A secret was sent to: paste.example, a.test" });
});

test("a file is named with its folder when that is what tells it", () => {
  const title = (path: string) => secretsOf({ ...clean, secret_reads: [path] })[0]!.title;
  expect(title("C:\\Users\\d\\.ssh\\id_rsa")).toBe("Read by the agent: .ssh/id_rsa");
  expect(title("/.env")).toBe("Read by the agent: .env");
});

test("a recording that cannot be trusted never looks clean", () => {
  expect(labels({})).toEqual([]);
  expect(labels({ changed_at: "2026-01-01T00:00:00Z" })).toEqual(["Unknown"]);
  expect(labels({ cut_at: "2026-01-01T00:00:00Z" })).toEqual(["Unknown"]);
  expect(labels({ cut_at: "2026-01-01T00:00:00Z", secret_reads: ["/p/.env"] })).toEqual(["1 read"]);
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
  expect(badge).toMatchObject({ kind: "others", label: "2 read by Shop +1" });
  expect(badge!.title).toBe("2 read by Shop, which the agent installed\n1 read by job.sh, which the agent installed");
});

test("a secret that was only refused to an installed program shows too, and such a recording is never folded", () => {
  const refused = {
    ...clean,
    calls: 0,
    files: 0,
    worked: 0,
    secret_others: [{ by: "job.sh", reads: [], tries: ["/etc/shadow"], blocks: [] }],
  };
  expect(secretsOf(refused)).toMatchObject([{ kind: "others", label: "1 denied to job.sh" }]);
  expect(secretsOf(refused)[0]!.title).toBe("1 denied to job.sh, which the agent installed");
  expect(isIdle(refused)).toBe(false);
  expect(isIdle({ ...refused, secret_others: [] })).toBe(true);
  expect(isAmong(refused, ["Denied by system"])).toBe(true);
  expect(isAmong(refused, ["Read"])).toBe(false);

  const blocked = { ...refused, secret_others: [{ by: "job.sh", reads: [], tries: [], blocks: ["/p/.env"] }] };
  expect(secretsOf(blocked)).toMatchObject([{ kind: "others", label: "1 blocked for job.sh" }]);
  expect(isIdle(blocked)).toBe(false);
  expect(isAmong(blocked, ["Blocked"])).toBe(true);
});
