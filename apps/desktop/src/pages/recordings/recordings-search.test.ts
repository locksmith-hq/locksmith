import { expect, test } from "vitest";
import { tell, type Row } from "./recordings-model";
import {
  didOf,
  lookingIn,
  matching,
  projectOf,
  readsFrom,
  showOf,
  sinceOf,
  timesOf,
  type Did,
} from "./recordings-search";
import { stepsOf } from "./recordings-steps";

let t = 1_798_000_000e9;
const row = (pid: number, what: string, more: Record<string, unknown> = {}): Row => ({
  t: (t += 1e9),
  pid,
  do: what,
  ...more,
});
const run = (pid: number, args: string[], did: () => Row[] = () => [], code = 0) => [
  row(1, "start", { child: pid }),
  row(pid, "args", { args }),
  ...did(),
  row(pid, "end", { code }),
];
const steps = stepsOf(
  tell([
    row(1, "recording", { agent: "Codex", platform: "linux", version: "1" }),
    ...run(2, ["git", "push"], () => [row(2, "connect", { to: "192.0.2.1:443", proto: "tcp", host: "GitHub.com" })]),
    ...run(3, ["dig"], () => [row(3, "lookup", { name: "github.com" })]),
    ...run(4, ["make"], () => [row(4, "create", { path: "/p/a.ts" })], 2),
    ...run(5, ["cat"], () => [row(5, "secret_read", { path: "/p/.env", program: "cat" })]),
    ...run(6, ["curl"], () => [
      row(6, "content", { of: "sent", name: "paste.test:443", bytes: 2, text: "hi", holds: ["/p/.env"] }),
    ]),
  ]),
);
const found = (did: Did[], words = "") => matching(steps, { did, words }).map((s) => s.what);

test("steps are found by what was done in them, and by the name of it", () => {
  expect(found(["site"])).toEqual(["git push", "curl"]);
  expect(found(["site"], "github")).toEqual(["git push"]);
  expect(found(["site"], "a.ts")).toEqual([]);
  expect(found(["file"])).toEqual(["make"]);
  expect(found(["failed"])).toEqual(["make"]);
  expect(found(["secret"])).toEqual(["cat"]);
  expect(found(["sent"], "paste")).toEqual(["curl"]);
  expect(found(["command"], "GIT")).toEqual(["git push"]);
  expect(found(["file", "sent"])).toEqual(["make", "curl"]);
  expect(found([], "a.ts")).toEqual(["make"]);
});

test("a recording found only by its project is shown whole", () => {
  const matches = [{ kind: "site" as const, body: "a.test", times: 1 }];
  expect(lookingIn({}, { did: [], words: "shop" })).toBeUndefined();
  expect(lookingIn({}, { did: ["failed"], words: "shop" })).toEqual({ did: ["failed"], words: "" });
  expect(lookingIn({ matches }, { did: [], words: " a " })).toEqual({ did: [], words: "a" });
  expect(lookingIn({ matches }, { did: [], words: "" })).toBeUndefined();
  const listed = matches.map((m) => ({ ...m, listed: true }));
  expect(lookingIn({ matches: listed }, { did: [], words: "a" })).toBeUndefined();
});

test("names, counts and times read plainly", () => {
  expect(["/p/shop/", "C:\\p\\shop", ""].map((folder) => projectOf({ folder }))).toEqual(["shop", "shop", ""]);
  expect([1, 1200].map(timesOf)).toEqual(["once", "1,200 times"]);
  expect(didOf(["Failed", "Reached a site"])).toEqual(["site", "failed"]);
  expect([["site"], ["sent"], ["command"], ["file"], ["site", "file"], []].map((d) => showOf(d as Did[]))).toEqual([
    "network",
    "secret",
    "all",
    "file",
    "all",
    "all",
  ]);
  const now = new Date(2026, 11, 26, 15, 30);
  expect(sinceOf(undefined)).toBeUndefined();
  expect(sinceOf("Today", now)).toBe(new Date(2026, 11, 26).toISOString());
  expect(sinceOf("Last 7 days", now)).toBe(new Date(2026, 11, 19, 15, 30).toISOString());
  expect(sinceOf("Last 30 days", now)).toBe(new Date(2026, 10, 26, 15, 30).toISOString());
});

test("a title reads the way of its own words", () => {
  const all = [
    "מיקום Argo תחת pi api",
    "PR שלא עובר בבדיקות",
    "إصلاح the build",
    "Fix the invoices",
    "Say שלום to the user",
    "",
  ];
  expect(all.map(readsFrom)).toEqual(["rtl", "rtl", "rtl", "ltr", "ltr", "ltr"]);
});
