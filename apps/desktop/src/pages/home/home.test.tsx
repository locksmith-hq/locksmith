import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp, tell } from "../../app-mock";
import type { Recorded } from "../recordings";
import type { Agent } from "../agents/computer";
import type { Finding } from "../findings/store";
import * as home from ".";
import { scaleOf } from "./ByDay";
import { changeOf, overviewOf, setRange, triesOf, type Kept } from "./overview";
import { fitting } from "./SecretFlow";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** A Sunday, at noon where the tests run. */
const NOON = new Date(2026, 11, 27, 12).getTime();

const agent = (name: string, rest: Partial<Agent> = {}): Agent => ({
  id: name,
  name,
  protected: "yes",
  folders: [],
  open: 1,
  since: null,
  seen: null,
  put_back: null,
  problem: null,
  ...rest,
});
const finding = (id: number, rule: string, since: number | null) =>
  ({ id, page: id + 70, file: `~/p/${id}/.env`, lines: [1], rule, since }) as Finding;
type Did = Recorded["secrets"][number];
const did = (outcome: Did["outcome"], what: string, at: number, from: string[] = []): Did => ({
  outcome,
  what,
  at,
  from,
});
const run = (id: string, name: string, at: number, secrets: Did[], began = at - HOUR): Recorded => ({
  id,
  agent: name,
  folder: "/home/dana/shop",
  began,
  last: at,
  secrets,
});

let agents: Agent[] | null;
let findings: Finding[];
let kept: Kept[];
let recorded: Recorded[] | null;
let approvals: { status: number; body: unknown };
/** Commands that fail, and what they say. */
let fails: Record<string, string>;
const go = vi.fn();

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  agents = [];
  findings = [];
  kept = [];
  recorded = null;
  approvals = { status: 200, body: { items: [] } };
  fails = {};
  go.mockClear();
  setRange("week");
  mockApp((command) => {
    if (fails[command]) throw { kind: "unavailable", message: fails[command] };
    if (command === "api") return { status: approvals.status, body: JSON.stringify(approvals.body) };
    if (command === "plugin:agents|agents") return agents;
    if (command === "plugin:findings|refused") return kept;
    if (command === "plugin:recordings|recorded_here") return recorded;
    if (command === "plugin:findings|found") return { at: 0, files: 1, folders: [], findings, resolved: [] };
    return null;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const stat = (label: string) =>
  screen.getAllByText(label).flatMap((e) => e.closest<HTMLElement>("[data-slot=stat]") ?? [])[0]!;
const panel = (title: string) => screen.getByRole("heading", { name: title }).closest<HTMLElement>("[data-slot=card]")!;
const settled = () => waitFor(() => expect(stat("Agents running")).toHaveTextContent(/\d/));

test("what the hooks blocked counts once, also when the recorder heard of it too", () => {
  const tries = triesOf({
    kept: [
      { agent: "Codex", what: "/home/dana/shop/.env", at: NOON },
      { agent: "Codex", what: "/home/dana/shop/.env", at: NOON + 1000 },
      { agent: "Codex", what: "/home/dana/shop/.env", at: NOON - DAY },
      { agent: "Codex", what: "the GitHub token", at: NOON - 5 },
      { agent: "Cursor", what: "/home/dana/shop/.npmrc", at: NOON - 6 },
      // Cursor ran Codex, which is what the recorder says.
      { agent: "Cursor", what: "/home/dana/shop/.env", at: NOON - 7 },
    ],
    recorded: [run("a", "Codex", NOON, [did("blocked", "~/shop/.env", NOON + 900)])],
  });
  expect(tries.map((t) => [t.agent, t.secret, t.where])).toEqual([
    ["Codex", ".env", "in shop"],
    ["Codex", "the GitHub token", ""],
    ["Cursor", ".npmrc", ""],
    ["Codex", ".env", ""],
  ]);
  expect(tries[0]!.at).toBe(NOON + 900);
});

test("a secret read again and again on one day is one, and a new one the next day", () => {
  const reads = [NOON, NOON - HOUR, NOON - DAY].map((at) => did("read", "/p/.env", at));
  const o = overviewOf("week", { kept: [], recorded: [run("a", "Codex", NOON, reads, NOON - DAY)] }, [], NOON);
  expect(o.totals).toEqual({ blocked: 0, read: 2, sent: 0 });
  expect(o.steps.map((s) => s.read)).toEqual([0, 0, 0, 0, 0, 1, 1]);
  expect(o.steps.map((s) => s.agents)).toEqual([0, 0, 0, 0, 0, 1, 1]);
});

test("each range has its own steps and only what happened in it", () => {
  const at = [NOON - 2 * HOUR, NOON - DAY, NOON - 6 * DAY, NOON - 20 * DAY];
  const activity = { kept: at.map((t) => ({ agent: "Codex", what: "/p/.env", at: t })), recorded: null };
  const all = [...at.map((t, i) => finding(i, "npm-token", t)), finding(9, "npm-token", null)];
  const of = (range: "day" | "week" | "month") => overviewOf(range, activity, all, NOON);
  const today = of("day");
  expect(today.steps).toHaveLength(13); // midnight to noon
  expect(today.steps[10]).toMatchObject({ blocked: 1, findings: 1 });
  expect(of("week").steps.at(-1)!.label).toBe(new Date(NOON).toLocaleDateString([], { weekday: "short" }));
  expect([today, of("week"), of("month")].map((o) => [o.totals.blocked, o.fresh.length, o.steps.length])).toEqual([
    [1, 1, 13],
    [3, 3, 7],
    [4, 4, 30],
  ]);
  expect(of("week").audited).toBe(false);
});

test("it compares only with a time when everything was counted", () => {
  const blocked = (...days: number[]) => days.map((d) => ({ agent: "Codex", what: "/p/.env", at: NOON - d * DAY }));
  const before = (range: "day" | "week" | "month", ...days: number[]) =>
    overviewOf(range, { kept: blocked(...days), recorded: null }, [], NOON).before?.blocked;
  expect(before("week", 1, 8, 9, 13)).toBe(3);
  expect(before("week", 1, 8, 9)).toBeUndefined(); // Locksmith was not there yet on the first of those days
  expect(before("day", 0, 1)).toBe(1);
  expect(before("month", 1, 29)).toBeUndefined();
  expect(changeOf("week", 3, 4)).toBe("25% less than the 7 days before");
  expect(changeOf("day", 6, 4)).toBe("50% more than yesterday by now");
  expect(changeOf("week", 4, 4)).toBe("Same as the 7 days before");
  expect(changeOf("week", 4, 0)).toBeUndefined();
  expect(changeOf("week", 4, undefined)).toBeUndefined();
});

test("more agents than fit are one row", () => {
  const of = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `A${i}`, blocked: 9 - i, read: 1, sent: 0 }));
  expect(fitting(of(4))).toHaveLength(4);
  expect(fitting(of(6)).at(-1)).toEqual({ name: "3 others", blocked: 6 + 5 + 4, read: 3, sent: 0 });
});

test("Home shows what agents did with secrets on this computer", async () => {
  const now = Date.now();
  agents = [agent("Codex", { since: now / 1000 - 60, open: 3, folders: ["shop"] }), agent("Cursor")];
  findings = [
    finding(1, "npm-token", now),
    finding(2, "stripe-live-key", now),
    finding(3, "private-key", now - 20 * DAY),
  ];
  recorded = [
    run("a", "Codex", now, [
      did("sent", "evil.test", now, ["/home/dana/shop/.env"]),
      did("read", "/home/dana/shop/.env", now - 1),
    ]),
    run("b", "Cursor", now, [did("blocked", "/home/dana/shop/key.pem", now - 2)]),
  ];
  render(<home.Page go={go} />);
  await settled();
  expect(stat("Agents running")).toHaveTextContent("3All protected");
  expect(stat("New findings")).toHaveTextContent("23 open");
  expect(stat("Reads blocked")).toHaveTextContent("1");
  expect(stat("Secrets sent")).toHaveTextContent("1Last by Codex");
  const flow = within(panel("Agents and your secrets"));
  expect(flow.getByLabelText("Codex: 0 Blocked, 1 Read, 1 Sent out")).toBeVisible();
  await userEvent.hover(flow.getByLabelText("Codex: 0 Blocked, 1 Read, 1 Sent out"));
  expect(flow.getByLabelText("Cursor: 1 Blocked, 0 Read, 0 Sent out")).toHaveStyle({ opacity: "0.35" });
  const latest = within(panel("Latest attempts")).getAllByRole("listitem");
  expect(latest.map((l) => l.textContent)).toEqual([
    expect.stringContaining("Codex sent .envto evil.test"),
    expect.stringContaining("Codex read .envin shop"),
    expect.stringContaining("Cursor was stopped from reading key.pemin shop"),
  ]);
  // The worst first.
  const news = within(panel("New findings")).getAllByRole("listitem");
  expect(news.map((l) => l.textContent)).toEqual([
    expect.stringContaining("~/p/2/.env"),
    expect.stringContaining("~/p/1/.env"),
  ]);
  expect(within(panel("Open now")).getByRole("button", { name: "Recordings of Codex" })).toBeVisible();
  for (const name of ["Agents", "All 3", "Recordings"]) await userEvent.click(screen.getByRole("button", { name }));
  expect(go.mock.calls).toEqual([["agents"], ["findings"], ["recordings"]]);
  go.mockClear();
  // An attempt leads to its recording, and a finding to its page.
  await userEvent.click(within(latest[2]!).getByRole("button", { name: /key\.pem/ }));
  await userEvent.click(within(news[0]!).getByRole("button", { name: "Stripe live key" }));
  expect(go.mock.calls).toEqual([["recordings/b"], ["findings/72"]]);
  findings = [...findings, { ...finding(4, "npm-token", now), file: "/home/dana/shop/.env" }];
  await userEvent.click(screen.getByRole("radio", { name: "By day" }));
  expect(flow.getByText("Sent out")).toBeVisible();
  expect(flow.queryByLabelText(/^Codex/)).toBeNull();
  // The days before had none.
  const days = flow.getAllByRole("img").map((d) => d.getAttribute("aria-label"));
  expect(days).toHaveLength(7);
  expect(days[0]).toMatch(/: 0 Blocked, 0 Read, 0 Sent out$/);
  await userEvent.hover(flow.getAllByRole("img").at(-1)!);
  expect(await screen.findByRole("tooltip")).toHaveTextContent("Sent out: 1");
});

test("without a recorder reads and sends are not known, which is not the same as none", async () => {
  kept = [{ agent: "Codex", what: "/p/.env", at: Date.now() }];
  render(<home.Page go={go} />);
  await settled();
  expect(stat("Secrets sent")).toHaveTextContent("–Agents are not recorded");
  expect(stat("Reads blocked")).toHaveTextContent("1By 1 agent");
  expect(screen.getByLabelText("Codex: 1 Blocked")).toBeVisible();
  expect(screen.getAllByText("Not recorded:")).toHaveLength(2);
  await userEvent.click(screen.getByRole("radio", { name: "By day" }));
  expect(within(panel("Agents and your secrets")).queryByText("Sent out")).toBeNull();
  // Nothing was blocked either: it says only what it knows, and leads to where recording is turned on.
  kept = [];
  await tell("findings");
  expect(await screen.findAllByText("Nothing was blocked in the last 7 days.")).toHaveLength(2);
  await userEvent.click(screen.getByRole("button", { name: "Record agents" }));
  expect(go).toHaveBeenLastCalledWith("recordings");
});

test("the period changes every number and what the texts say", async () => {
  recorded = [run("a", "Codex", Date.now() - 20 * DAY, [did("read", "/p/.env", Date.now() - 20 * DAY)])];
  render(
    <>
      <home.Tools />
      <home.Page go={go} />
    </>,
  );
  await settled();
  expect(stat("Reads blocked")).toHaveTextContent("0None in the last 7 days");
  expect(screen.getAllByText("No agent tried to read or send a secret in the last 7 days.")).toHaveLength(2);
  await userEvent.click(screen.getByRole("radio", { name: "30 days" }));
  expect(await screen.findByLabelText("Codex: 0 Blocked, 1 Read, 0 Sent out")).toBeVisible();
  await userEvent.click(screen.getByRole("radio", { name: "Today" }));
  expect(stat("Secrets sent")).toHaveTextContent("0None today");
  expect(screen.getByText("Nothing new was found today.")).toBeVisible();
  expect(screen.getByRole("radio", { name: "By hour" })).toBeVisible();
});

test("only agents that cannot read secret files are called protected", async () => {
  const says = async (...states: Agent["protected"][]) => {
    agents = states.map((s, i) => agent(`Agent ${i}`, { protected: s, since: 1 }));
    render(<home.Page go={go} />);
    await settled();
    const text = stat("Agents running").textContent;
    cleanup();
    return text;
  };
  expect(await says()).toContain("None found yet");
  expect(await says("yes", "yes")).toContain("All protected");
  expect(await says("no", "after_review", "hooks_off")).toContain("2 need setup");
  expect(await says("after_restart")).toContain("1 needs setup");
  expect(await says("yes", "hooks_off", "unconfirmed")).toContain("1 unprotected");
  expect(await says("yes", "unconfirmed")).toContain("1 not verified");
  agents = [agent("Gemini CLI", { protected: "hooks_off", since: 1 })];
  render(<home.Page go={go} />);
  await settled();
  expect(within(panel("Open now")).getByRole("listitem")).toHaveTextContent("Unprotected");
});

test("it starts with what waits for the user", async () => {
  approvals.body = { items: [{ id: "apv_1", agent_name: "Codex" }] };
  agents = [
    agent("Cursor", { put_back: Date.now() / 1000 - 120 }),
    agent("Kiro", { put_back: Date.now() / 1000 - 3 * 86_400 }),
  ];
  render(<home.Page go={go} />);
  expect(await screen.findByText("Codex waits for your answer")).toBeVisible();
  expect(await screen.findByText(/The hook of Cursor was removed/)).toBeVisible();
  expect(screen.queryByText(/The hook of Kiro/)).toBeNull(); // old news
  await userEvent.click(screen.getByRole("button", { name: "Review" }));
  expect(go).toHaveBeenCalledWith("approvals");
  approvals.body = { items: [1, 2].map((n) => ({ id: `apv_${n}`, agent_name: `Agent ${n}` })) };
  await tell("live", ["approvals"]);
  expect(await screen.findByText("2 requests wait for your answer")).toBeVisible();
  expect(home.useCount()).toBeUndefined();
});

test("a part that cannot be read says why and hides nothing else", async () => {
  approvals = { status: 503, body: { title: "Locksmith is starting" } };
  fails = { "plugin:findings|refused": "No list", recorded: "No recordings" };
  agents = [agent("Cursor", { since: 1 })];
  render(<home.Page go={go} />);
  await settled();
  expect(await screen.findByText("Locksmith is starting")).toBeVisible();
  expect(await screen.findByText("No list")).toBeVisible();
  expect(within(panel("Open now")).getByText("Cursor")).toBeVisible();
  expect(stat("New findings")).toHaveTextContent("0 open");
  cleanup();
  fails = { "plugin:agents|agents": "No agents", "plugin:findings|found": "No scan" };
  render(<home.Page go={go} />);
  expect(await screen.findByText("No agents")).toBeVisible();
  expect(stat("Agents running")).toHaveTextContent("–");
});

test("it is read again while it can be seen", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  render(<home.Page go={go} />);
  await settled();
  kept = [{ agent: "Codex", what: "/p/.env", at: Date.now() }];
  await act(() => vi.advanceTimersByTime(30_000));
  vi.useRealTimers();
  expect(await screen.findByLabelText("Codex: 1 Blocked")).toBeVisible();
});

test("the numbers beside the bars are whole and round, and the highest bar fits", () => {
  expect(scaleOf(0)).toEqual([0, 1]);
  expect(scaleOf(3)).toEqual([0, 1, 2, 3]);
  expect(scaleOf(7)).toEqual([0, 2, 4, 6, 8]);
  expect(scaleOf(41)).toEqual([0, 20, 40, 60]);
  expect(scaleOf(370)).toEqual([0, 100, 200, 300, 400]);
});
