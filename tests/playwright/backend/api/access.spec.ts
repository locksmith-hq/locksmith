import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test } from "../../fixtures/agents";
import { operations, type Ids, type Operation } from "../../fixtures/contract";
import { furnish } from "../../fixtures/furnish";
import { outcome, Person, Team } from "../../fixtures/people";
import { TARGET } from "../../stacks/target";

// Every operation of the API, called by someone who should get nothing: nobody, someone of another workspace, and a
// member without the permission. The list comes from the API's own document and `authz.lock`, so a new route is here
// the day it is added.

const root = new URL("../../../../", import.meta.url).pathname;
const all = operations().filter((o) => !o.path.startsWith("/internal/"));
/** Changes nothing may be left of, and calls that end the caller's own session. */
const SKIP = new Set(["auth_logout", "auth_logout_all", "auth_sign_out", "open_live_stream"]);
/** What the dev-only sign-in (LOCKSMITH_DEV_AUTH) answers without a token, and an install never does. */
const DEV_ONLY = new Set(TARGET.name === "cloud" ? ["create_org"] : []);
/** Looks at the invite's own token before the caller's. */
const OWN_TOKEN = new Set(["accept_invite"]);
const swept = all.filter((o) => !SKIP.has(o.id));
/** The ids of the furnished workspace, without the words `ids` also holds (a version, a tool's name). */
const rows = () => Object.values(ids).filter((id) => id.length > 13);
/** Routes about a workspace's own things: an id in the path, or one of its ids in the query or body. */
const aboutARow = (o: Operation, sent: string) =>
  !o.path.startsWith("/v1/me/") && (o.params.length > 0 || rows().some((id) => sent.includes(id)));
/** What an answer shows of the workspace: a name with the mark, however it is spelled, or an id the caller didn't send. */
const shows = (answer: string, sent: string) =>
  answer.toLowerCase().replaceAll("_", "-").includes(mark) ||
  rows().some((id) => answer.includes(id) && !sent.includes(id));

/** A list with nothing in it: what some lists of a project answer for one the caller has never heard of. */
const empty = (body: string) => /^\{[^}]*"items":\[\]/.test(body);

let team: Team;
let ids: Ids;
const mark = `mark-${randomBytes(4).toString("hex")}`;

test.describe.configure({ mode: "serial" });
test.setTimeout(300_000);

test.beforeAll(async ({ mcpUpstream }) => {
  test.setTimeout(120_000);
  team = await Team.create(1);
  const made = await furnish(team.owner, mark, mcpUpstream.url);
  ids = made.ids;
  for (const m of made.missing) console.log(`not made: ${m}`);
});
test.afterAll(() => team?.dispose());

/** What the owner sees of the workspace, to compare before and after. */
async function picture() {
  const seen: Record<string, unknown> = {};
  for (const o of swept.filter(
    (o) => o.method === "GET" && !/audit|live|activity|notifications|sign-in/.test(o.path),
  )) {
    const { path } = o.request(ids);
    const r = await team.owner.call("GET", path);
    seen[path] = r.ok() ? (await r.text()).replace(/"[^"]*T\d\d:\d\d:[^"]*"/g, '"time"') : r.status();
  }
  return seen;
}

test("nobody without a token gets in", async ({ api }) => {
  const open = new Set(
    /Need::Public,\s*&\[([^\]]*)\]/
      .exec(readFileSync(`${root}services/control-plane/src/authz/routes.rs`, "utf8"))?.[1]
      ?.match(/"\w+"/g)
      ?.map((s) => s.slice(1, -1)) ?? [],
  );
  expect(open.size).toBeGreaterThan(10);
  const answered: string[] = [];
  for (const o of swept.filter((o) => !open.has(o.id) && !DEV_ONLY.has(o.id) && !OWN_TOKEN.has(o.id))) {
    const { path, body } = o.request(ids);
    const r = await api.fetch(path, { method: o.method, data: body, headers: { "x-locksmith-org": team.org } });
    if (r.status() !== 401) answered.push(`${o.method} ${o.path}: ${await outcome(r)}`);
  }
  expect(answered).toEqual([]);
});

test("someone of another workspace reaches nothing of this one", { tag: "@new-user" }, async () => {
  const outsider = await Person.create("outsider");
  const before = await picture();
  const reached: string[] = [];
  const unproven: string[] = [];
  for (const org of [outsider.org, team.org])
    for (const o of swept) {
      const { path, body } = o.request(ids);
      const r = await outsider.send(org, o.method, path, body);
      const text = await r.text();
      const line = `${org === team.org ? "in it" : "from their own"}: ${o.method} ${o.path}: ${await outcome(r)}`;
      const sent = `${decodeURIComponent(path)} ${JSON.stringify(body ?? "")}`;
      if (shows(text, sent)) reached.push(`shows something of it: ${line}`);
      else if (r.status() >= 500) reached.push(`fails: ${line}`);
      else if (r.ok() && aboutARow(o, sent) && !empty(text)) reached.push(line);
      else if (aboutARow(o, sent) && ![401, 403, 404].includes(r.status())) unproven.push(line);
    }
  for (const u of unproven) console.log(`refused for its shape, not its caller: ${u}`);
  await outsider.dispose();
  expect(reached).toEqual([]);
  expect(await picture()).toEqual(before);
});

test("a member is refused every route of a permission they don't hold", async () => {
  const lock = readFileSync(`${root}services/control-plane/authz.lock`, "utf8");
  const needs = new Map<string, string>();
  let permission = "";
  for (const line of lock.split("\n")) {
    // The file's last part lists what an API key may call, under headings that name no permission.
    if (/^\S/.test(line)) permission = /^([\w.]+) \(/.exec(line)?.[1] ?? "";
    const route = /^ {2}route (\w+)/.exec(line)?.[1];
    if (route && permission) needs.set(route, permission);
  }
  const held = (await team.member.ok<{ permissions: string[] }>("GET", "/v1/orgs/current/permissions")).permissions;
  const wrong: string[] = [];
  for (const o of swept) {
    const need = needs.get(o.id);
    if (!need || held.includes(need)) continue;
    const { path, body } = o.request(ids);
    const r = await team.member.call(o.method, path, body);
    if (r.status() !== 403) wrong.push(`${o.method} ${o.path} (${need}): ${await outcome(r)}`);
  }
  expect(wrong).toEqual([]);
});
