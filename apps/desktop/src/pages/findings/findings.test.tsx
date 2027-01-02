import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { Cloud, Database, FileKey2, GitBranch, KeyRound, LockKeyhole, RectangleEllipsis, Webhook } from "lucide-react";
import { kindOf, lookOf } from "./kind";
import type { Activity } from "../home/overview";
import { Item, Page, useCount } from "./index";
import { severityOf } from "./severity";
import { forget } from "../../lib/bridge";
import { show, type Finding, type Kept, type Line, type Outcome, type Report } from "./store";

const KEY: Finding = {
  id: 7,
  page: 71,
  file: "~/code/acme-api/.env.staging",
  lines: [4],
  rule: "stripe-live-key",
  sure: true,
  modified: Date.now() - 3 * 86_400_000,
  ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.staging stripe-live-key" },
  repository: "acme_api",
  change: { name: "STRIPE_KEY", edits: [{ before: "STRIPE_KEY=••••••••", after: null }] },
  removes: 1,
  since: null,
  blocked: null,
  watched: "yes",
};
const PEM: Finding = {
  ...KEY,
  id: 8,
  page: 81,
  file: "~/dev.pem",
  lines: [1],
  rule: "private-key",
  sure: false,
  modified: null,
  ignore: null,
  repository: null,
  change: null,
  removes: null,
};
const report = (...findings: Finding[]): Report => ({ at: Date.now(), files: 3, folders: [], findings, resolved: [] });

let found: Report;
let outcome: Outcome;
let refuse: Record<string, string>;
let answers: Record<string, unknown>;
let kept: Kept[];
let calls: [string, unknown][];
let activity: Activity;
let around: Line[];
const go = vi.fn();

const environment = (id: string, name: string, production = false) => ({ id, name, production });

beforeEach(() => {
  found = report(KEY, PEM);
  outcome = "moved";
  refuse = {};
  kept = [];
  calls = [];
  activity = { kept: [], recorded: null };
  around = [
    { number: 3, parts: [{ text: "DB_PASSWORD=" }, "hidden"] },
    { number: 4, parts: [{ text: "STRIPE_KEY=" }, "key", { text: " # live" }] },
    { number: 9, parts: [{ text: "PORT=3000" }] },
  ];
  go.mockClear();
  forget();
  answers = {
    "/v1/projects": {
      items: [
        { id: "prj_web", name: "acme-web" },
        { id: "prj_api", name: "acme-api" },
      ],
    },
    "/v1/projects/prj_api/environments": {
      items: [
        environment("env_prod", "production", true),
        environment("env_dev", "development"),
        environment("env_stg", "staging"),
      ],
    },
    "/v1/projects/prj_web/environments": {
      items: [environment("env_wp", "production", true), environment("env_wd", "development")],
    },
    "/v1/secrets": { items: [{ id: "sec_1", name: "TAKEN", environment_id: "env_stg", project_id: "prj_api" }] },
  };
  mockIPC(
    (command, args) => {
      calls.push([command, args]);
      if (refuse[command]) throw { kind: "unavailable", message: refuse[command] };
      if (command === "plugin:findings|found") return found;
      if (command === "plugin:findings|refused") return activity.kept;
      if (command === "plugin:recordings|recorded_here") return activity.recorded;
      if (command === "plugin:findings|move_key") return { outcome, report: report(PEM) };
      if (command === "plugin:findings|remove_keys") {
        const { ids } = args as { ids: number[] };
        if (!kept.length) found = { ...found, findings: found.findings.filter((f) => !ids.includes(f.id)) };
        return { kept, report: found };
      }
      if (command === "plugin:findings|open_file") return undefined;
      if (command === "plugin:findings|lines_around") return around;
      if (command === "plugin:findings|add_folder") {
        const { name, on } = args as { name: string; on: boolean };
        const folders = found.folders.map((f) => (f.name === name ? { name, added: on } : f));
        found = { ...found, folders, findings: on ? [KEY] : [] };
        return found;
      }
      const path = (args as { path: string }).path.split("?")[0]!;
      const body = answers[path];
      return body
        ? { status: 200, body: JSON.stringify(body) }
        : { status: 503, body: JSON.stringify({ title: "Locksmith is starting" }) };
    },
    { shouldMockEvents: true },
  );
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const Count = () => <output>{useCount() ?? "none"}</output>;

/** Chooses an action in the menu of a finding's row. */
async function choose(file: RegExp, action: string) {
  await userEvent.click(await screen.findByRole("button", { name: new RegExp(`^Actions for .*${file.source}`) }));
  await userEvent.click(await screen.findByRole("menuitem", { name: action }));
}

async function openMove() {
  // The list may be the one an earlier test left, until this scan is read.
  act(() => show(found));
  render(<Page go={go} />);
  await choose(/\.env\.staging/, "Move to workspace");
  const dialog = await screen.findByRole("dialog", { name: "Move key to workspace" });
  await within(dialog).findByRole("combobox", { name: /Environment/ });
  return within(dialog);
}

test("a first scan that fails says why, and scanning again shows what is there", async () => {
  refuse["plugin:findings|found"] = "Your home folder could not be read.";
  render(
    <>
      <Count />
      <Page go={go} />
    </>,
  );
  expect(await screen.findByText("Your home folder could not be read.")).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("none");
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Scan again" }));
  const rows = within(await screen.findByRole("table")).getAllByRole("row");
  expect(rows[0]).toHaveTextContent("File pathTypeConfidenceSeveritySecretsActions");
  expect(rows[1]).toHaveTextContent(
    "~/code/acme-api/.env.stagingLine 4, Stripe live key, high confidenceStripe live keyHighCritical",
  );
  expect(rows[2]).toHaveTextContent("~/dev.pemLine 1, Private key, medium confidencePrivate keyMediumCritical");
  expect(screen.getByRole("status")).toHaveTextContent("2");
  expect(screen.queryByText("Your home folder could not be read.")).toBeNull();
  expect(calls.at(-1)).toEqual(["plugin:findings|found", { again: true }]);
});

test("a click on a finding opens its page, and one on its buttons does not", async () => {
  act(() => show(found));
  render(<Page go={go} />);
  const row = (await screen.findAllByRole("row"))[1]!;
  await userEvent.click(within(row).getByRole("checkbox"));
  await userEvent.click(within(row).getByRole("button", { name: `Open ${KEY.file}` }));
  await choose(/\.env\.staging/, "Move to workspace");
  await userEvent.click(await screen.findByRole("dialog"));
  await userEvent.keyboard("{Escape}");
  expect(go).not.toHaveBeenCalled();
  await userEvent.click(within(row).getByText("Stripe live key"));
  await userEvent.click(within(row).getByRole("button", { name: `${KEY.file}, line 4` }));
  expect(go.mock.calls).toEqual([["findings/71"], ["findings/71"]]);
});

test("the list is as the user left it when they come back", async () => {
  act(() => show(found));
  const first = render(<Page go={go} />);
  await userEvent.click(await screen.findByRole("button", { name: "File path" }));
  first.unmount();
  const second = render(<Page go={go} />);
  expect(await screen.findByRole("columnheader", { name: "File path" })).toHaveAttribute("aria-sort", "ascending");
  await userEvent.click(screen.getByRole("tab", { name: /Resolved/ }));
  second.unmount();
  render(<Page go={go} />);
  expect(await screen.findByRole("tab", { name: /Resolved/ })).toHaveAttribute("aria-selected", "true");
});

test("the page of a finding shows what is known about it, and leads back to the list", async () => {
  act(() => show(found));
  const { unmount } = render(<Item item="71" go={go} />);
  expect(await screen.findByRole("heading", { level: 1, name: "STRIPE_KEY" })).toBeVisible();
  for (const says of [
    "Open",
    "line 4",
    "Stripe live key",
    "acme_api",
    "3d ago",
    "/.env.staging stripe-live-key",
    /^It opens a cloud account/,
    /^Only this type of key/,
  ])
    expect(screen.getByText(says)).toBeVisible();
  expect(screen.getAllByText(KEY.file)).toHaveLength(2);
  for (const name of ["Critical severity", "High confidence"])
    expect(screen.getByRole("heading", { level: 2, name })).toBeVisible();
  expect(screen.getByText(/Move it to the workspace, .* then make a new one at its provider/)).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Findings" }));
  expect(go).toHaveBeenCalledWith("findings");
  unmount();

  // This one has less to say.
  render(<Item item="81" go={go} />);
  expect(await screen.findByRole("heading", { level: 1, name: "Private key" })).toBeVisible();
  expect(screen.getByRole("heading", { name: "Medium confidence" })).toBeVisible();
  expect(screen.getByText(/could break the file, so take it out by hand/)).toBeVisible();
  expect(screen.getByText("private-key")).toBeVisible();
  for (const absent of ["Type", "Repository", "File changed", /Not a key/])
    expect(screen.queryByText(absent)).toBeNull();
});

test("the page of a finding shows its file around the key, and reads it again when it changed", async () => {
  act(() => show(found));
  render(<Item item="71" go={go} />);
  const lines = within(await screen.findByRole("list", { name: "Lines around the key" }));
  expect(calls).toContainEqual(["plugin:findings|lines_around", { id: 7 }]);
  expect(lines.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
    "3DB_PASSWORD=••••••••hidden",
    "4STRIPE_KEY=••••••••the key, hidden # live",
    "9PORT=3000",
  ]);
  expect(screen.getByText("⋮")).toBeInTheDocument();

  // The file changes, so Rust refuses and the list is read again.
  refuse["plugin:findings|lines_around"] = "The file changed since the scan. Look at the finding again.";
  calls = [];
  act(() => show({ ...found, findings: [{ ...KEY, modified: Date.now() }, PEM] }));
  expect(await screen.findByText(/^The file changed since the scan/)).toBeVisible();
  expect(screen.getByText("STRIPE_KEY=••••••••")).toBeVisible();
  await waitFor(() => expect(calls.map(([c]) => c)).toContain("plugin:findings|found"));
  delete refuse["plugin:findings|lines_around"];
  act(() => show({ ...found, findings: [{ ...KEY, lines: [5] }, PEM] }));
  expect(await screen.findByRole("list", { name: "Lines around the key" })).toBeVisible();
});

test("a finding offers only what can be done with it, in its menu and on its page", async () => {
  found = report(KEY, { ...PEM, removes: 5 }, { ...PEM, id: 9, page: 91, file: "~/odd.pem" });
  act(() => show(found));
  for (const [file, item, actions] of [
    [/\.env\.staging/, "71", ["Move to workspace", "Open file", "Remove from file"]],
    [/dev\.pem/, "81", ["Open file", "Remove from file"]],
    [/odd\.pem/, "91", ["Open file"]],
  ] as const) {
    const list = render(<Page go={go} />);
    await userEvent.click(await screen.findByRole("button", { name: new RegExp(`^Actions for .*${file.source}`) }));
    expect((await screen.findAllByRole("menuitem")).map((i) => i.textContent)).toEqual(actions);
    list.unmount();
    const page = render(<Item item={item} go={go} />);
    await screen.findByRole("heading", { level: 1 });
    const all = ["Move to workspace", "Open file", "Remove from file"];
    expect(all.filter((name) => screen.queryByRole("button", { name }))).toEqual(actions);
    page.unmount();
  }
});

test("a finding that is removed on its page is resolved there", async () => {
  act(() => show(found));
  render(<Item item="71" go={go} />);
  refuse["plugin:findings|open_file"] = "The file could not be opened.";
  await userEvent.click(await screen.findByRole("button", { name: "Open file" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The file could not be opened.");
  await userEvent.click(screen.getByRole("button", { name: "Remove from file" }));
  const resolved = {
    page: 71,
    file: KEY.file,
    rule: KEY.rule,
    name: "STRIPE_KEY",
    how: "removed" as const,
    at: Date.now(),
    watched: "yes" as const,
  };
  found = { ...found, resolved: [resolved] };
  await userEvent.click(await screen.findByRole("button", { name: "Remove key" }));
  expect(await screen.findByText(/^The key is no longer in this file\./)).toBeVisible();
  expect(screen.getByText("Removed")).toBeVisible();
  expect(screen.getByRole("heading", { level: 1, name: "STRIPE_KEY" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "Remove from file" })).toBeNull();
  act(() => show({ ...found, resolved: [{ ...resolved, how: "moved" }] }));
  expect(await screen.findByText(/^The key is in the workspace now\./)).toBeVisible();
});

test("a finding that is not listed any more says so", async () => {
  act(() => show(found));
  render(<Item item="5" go={go} />);
  expect(await screen.findByText("This finding is no longer listed")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "All findings" }));
  expect(go).toHaveBeenCalledWith("findings");
});

test("the page of a finding says what agents did with its file, each with its recording", async () => {
  const at = Date.now() - 60_000;
  const path = "/home/dana/code/acme-api/.env.staging";
  activity = {
    kept: [{ agent: "Codex", what: path, at: at - 86_400_000 * 2 }],
    recorded: [
      {
        id: "c1",
        agent: "Claude Code",
        folder: "/home/dana/code/acme-api",
        began: at,
        last: at,
        secrets: [
          { outcome: "read", what: path, from: [], at },
          { outcome: "read", what: path, from: [], at: at - 1 },
          { outcome: "sent", what: "paste.example", from: [path], at: at + 1000 },
          { outcome: "read", what: "/home/dana/other/.env", from: [], at },
        ],
      },
    ],
  };
  act(() => show(found));
  const { unmount } = render(<Item item="71" go={go} />);
  const list = within(await screen.findByRole("region", { name: "Agent activity" }));
  const rows = await list.findAllByRole("listitem");
  expect(rows).toHaveLength(2);
  expect(rows[0]).toHaveTextContent(/^ReadClaude Code in acme-api, 2 times that day/);
  expect(rows[1]).toHaveTextContent(/^BlockedCodex/);
  expect(within(rows[1]!).queryByRole("button", { name: "Recording" })).toBeNull();
  await userEvent.click(within(rows[0]!).getByRole("button", { name: "Recording" }));
  expect(go).toHaveBeenCalledWith("recordings/c1");
  unmount();

  act(() => show(report(KEY, { ...PEM, watched: "yes" })));
  const other = render(<Item item="81" go={go} />);
  expect(await screen.findByText("No agent tried to read this file in the last 30 days.")).toBeVisible();
  other.unmount();
  activity = { kept: [], recorded: null };
  render(<Item item="81" go={go} />);
  expect(await screen.findByText(/is known only once this computer is recorded/)).toBeVisible();
});

const did = (outcome: "read" | "sent", what: string, at: number, from: string[] = []) => ({ outcome, what, from, at });
const recording = (id: string, agent: string, secrets: ReturnType<typeof did>[]) => ({
  id,
  agent,
  folder: "",
  began: 0,
  last: 0,
  secrets,
});

test("a finding says when its secrets were sent out, where to and by whom", async () => {
  const path = "/Users/dana/code/acme-api/.env.staging";
  const at = (day: number) => new Date(2026, 11, day, 9, 5).getTime();
  const sends = [1, 2, 3, 4, 5].map((d) => did("sent", `site-${d}.example`, at(d), [path, "/Users/dana/other"]));
  activity = {
    kept: [],
    recorded: [
      recording("c1", "Codex", sends),
      // From another file to the same site, so it is not of this finding.
      recording("c2", "Cursor", [
        did("sent", "late.example", at(9), [path]),
        did("sent", "late.example", at(10), ["/Users/dana/other"]),
      ]),
    ],
  };
  act(() => show(found));
  render(<Item item="71" go={go} />);
  const table = within(await screen.findByRole("table", { name: "Sent out" }));
  const rows = () => table.getAllByRole("row").slice(1);
  expect(rows()).toHaveLength(5);
  expect(rows()[0]).toHaveTextContent(/^late\.exampleDec 9, 2026, 09:05.*Cursor/);
  expect(screen.getByRole("group", { name: "Sent out" })).toHaveTextContent(/^6Sent outLast by Cursor/);
  expect(screen.getByRole("group", { name: "Agent reads" })).toHaveTextContent(/^0Agent readsNo agent read this file/);
  // The recording findings above have six as well.
  const more = screen.getAllByRole("button", { name: "Show all 6" });
  await userEvent.click(more.at(-1)!);
  expect(rows()).toHaveLength(6);
  expect(more.at(-1)).not.toBeInTheDocument();
  await userEvent.click(within(rows()[5]!).getByRole("button", { name: "Open" }));
  expect(go).toHaveBeenCalledWith("recordings/c1");
});

test("the list says what agents did with each file, and never says none where nobody knows", async () => {
  const file = (id: number, name: string, watched: Finding["watched"] = "yes"): Finding => ({
    ...KEY,
    id,
    page: id,
    file: name,
    watched,
  });
  found = report(
    { ...file(1, "~/a/.env"), blocked: { agent: "Claude Code", at: 5000, times: 6 } },
    file(2, "~/b/.env"),
    file(3, "~/.zshrc", "no"),
    file(4, "~/c/.env"),
    file(6, "~/.npmrc", "no"),
  );
  activity = {
    kept: [
      ...[1, 2, 3, 4, 5].map((at) => ({ agent: "Codex", what: "/home/dana/a/.env", at })),
      { agent: "Claude Code", what: "/home/dana/a/.env", at: 5000 },
      { agent: "Cursor", what: "/home/dana/b/.env", at: 6000 },
    ],
    recorded: [
      recording("c1", "Codex", [
        did("read", "/home/dana/a/.env", 1000),
        did("read", "/home/dana/b/.env", 1000),
        did("read", "/home/dana/b/.env", 9_000_000),
        did("sent", "x.example", 2000, ["/home/dana/.zshrc"]),
        did("sent", "a.example", 3000, ["/home/dana/a/.env"]),
        did("sent", "c.example", 4000, ["/home/dana/a/.env"]),
      ]),
      recording("c2", "Cursor", [did("sent", "b.example", 5000, ["/home/dana/a/.env"])]),
    ],
  };
  act(() => show(found));
  const { unmount } = render(<Page go={go} />);
  const secrets = async (name: string) => {
    const row = (await screen.findByRole("button", { name: `Open ${name}` })).closest("tr")!;
    return row.querySelectorAll("td")[5]!;
  };
  const press = async (name: RegExp, at: string) =>
    userEvent.click(within(await secrets(at)).getByRole("button", { name }));
  const tip = (text: string | RegExp) => waitFor(() => expect(screen.getByRole("tooltip")).toHaveTextContent(text));
  await waitFor(async () => expect(await secrets("~/b/.env")).toHaveTextContent(/^2$/));
  expect(await secrets("~/a/.env")).toHaveTextContent(/^136$/);
  expect(await secrets("~/c/.env")).toHaveTextContent(/^None$/);
  // It is known that one was sent, and not whether one was read.
  expect(await secrets("~/.zshrc")).toHaveTextContent(/^1Unknown$/);
  expect(await secrets("~/.npmrc")).toHaveTextContent(/^Unknown$/);

  // Each agent once, with every site, the one that did it last first.
  await press(/^Sent out/, "~/a/.env");
  await tip(
    /^Sent out at least 3 times in the last 30 days.*Cursor.*agob\.example.*Codex2 times, last .*agoc\.examplea\.example$/,
  );
  await press(/^Read by agents at least once/, "~/a/.env");
  await tip(/^Read by agents at least once in the last 30 days.*Codex/);
  await press(/^Blocked by Locksmith 6 times/, "~/a/.env");
  await tip(/Claude Code.* agoCodex5 times, last .* ago$/);
  expect(go).not.toHaveBeenCalled();

  // Sent is worse than read, and what nobody knows is last both ways.
  const order = () => [...document.querySelectorAll("tbody tr td:nth-child(6)")].map((e) => e.textContent);
  const head = screen.getByRole("button", { name: "Secrets" });
  await userEvent.click(head);
  expect(order()).toEqual(["136", "1Unknown", "2", "None", "Unknown"]);
  await userEvent.click(head);
  expect(order()).toEqual(["None", "2", "1Unknown", "136", "Unknown"]);
  await press(/not recorded/, "~/.npmrc");
  await tip("Reads of this file are not recorded");
  unmount();

  // The hooks' log says nothing of what is recorded.
  refuse = { "plugin:findings|refused": "The log cannot be read." };
  found = report(file(5, "~/.aws/credentials", "not_sign_in"));
  act(() => show(found));
  const failing = render(<Page go={go} />);
  await userEvent.hover(await within(await secrets("~/.aws/credentials")).findByText("None"));
  await tip(/other than to sign in with it/);
  failing.unmount();
  refuse = {};
  // A block does not hide that nobody knows of reads and sends, and one named in another way has its last agent.
  found = report(file(1, "~/a/.env"), { ...file(2, "~/b/.env"), blocked: { agent: "Cursor", at: 5000, times: 2 } });
  act(() => show(found));

  activity = { kept: [], recorded: null };
  render(<Page go={go} />);
  expect(
    await within(await secrets("~/a/.env")).findByRole("button", {
      name: "Known only once this computer is recorded",
    }),
  ).toHaveTextContent("Unknown");
  expect(await secrets("~/b/.env")).toHaveTextContent(/^2Unknown$/);
  await press(/^Blocked by Locksmith 2 times/, "~/b/.env");
  await tip(/Cursorthe last, .* ago$/);
});

test("a finding's file opens, and one that cannot says why beside it", async () => {
  act(() => show(found));
  render(<Page go={go} />);
  await screen.findByRole("table");
  refuse["plugin:findings|open_file"] = "The file is no longer there. Scan again.";
  await userEvent.click(screen.getByRole("button", { name: "Open ~/dev.pem" }));
  // In the row under the finding, not above the table.
  expect(await within(screen.getByRole("table")).findByRole("alert")).toHaveTextContent(
    "The file is no longer there. Scan again.",
  );
  expect(calls).toContainEqual(["plugin:findings|open_file", { id: 8 }]);
  delete refuse["plugin:findings|open_file"];
  await userEvent.click(screen.getByRole("button", { name: "Open ~/dev.pem" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
});

test("a key is removed only after the user agrees", async () => {
  found = report(KEY, { ...PEM, removes: 5 });
  act(() => show(found));
  render(<Page go={go} />);
  const ask = async () => {
    await choose(/dev\.pem/, "Remove from file");
    return within(await screen.findByRole("alertdialog", { name: "Remove the key from ~/dev.pem?" }));
  };
  let dialog = await ask();
  expect(dialog.getByText(/^Private key, lines 1 to 5\..* keeps no copy/)).toBeVisible();
  await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));
  expect(calls.map(([c]) => c)).not.toContain("plugin:findings|remove_keys");

  kept = [{ file: "~/dev.pem", why: "The file changed since the scan. Look at the finding again." }];
  dialog = await ask();
  found = report(KEY, { ...PEM, id: 9, lines: [2], removes: 5 });
  await userEvent.click(dialog.getByRole("button", { name: "Remove key" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("~/dev.pem: The file changed since the scan.");
  // The finding as its file is now, which can be tried again.
  expect(await screen.findByRole("button", { name: "~/dev.pem, line 2" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "~/dev.pem, line 1" })).toBeNull();

  kept = [];
  dialog = await ask();
  await userEvent.click(dialog.getByRole("button", { name: "Remove key" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "~/dev.pem, line 2" })).toBeNull());
  expect(calls).toContainEqual(["plugin:findings|remove_keys", { ids: [9] }]);
  expect(screen.getByRole("button", { name: "~/code/acme-api/.env.staging, line 4" })).toBeVisible();
});

test("selected findings are removed together, and one the user has to remove cannot be selected", async () => {
  const at = (id: number, file: string, rule = "stripe-live-key"): Finding => ({ ...KEY, id, lines: [id], file, rule });
  found = report(at(1, "~/a/.env"), at(2, "~/a/.env"), at(3, "~/b/.env", "github-token"), { ...PEM, id: 4 });
  act(() => show(found));
  render(<Page go={go} />);
  const box = (name: string) => screen.getByRole("checkbox", { name });
  await screen.findByRole("button", { name: "~/b/.env, line 3" });
  expect(box("Select ~/dev.pem, line 1")).toBeDisabled();
  expect(screen.queryByRole("toolbar")).toBeNull();

  await userEvent.click(box("Select ~/a/.env, line 1"));
  expect(box("Select all")).toHaveAttribute("aria-checked", "mixed");
  await userEvent.click(box("Select ~/a/.env, line 2"));
  expect(screen.getByRole("toolbar")).toHaveTextContent("2 selected");
  await userEvent.click(screen.getByRole("button", { name: "Clear" }));
  expect(screen.queryByRole("toolbar")).toBeNull();

  await userEvent.click(box("Select all"));
  expect(box("Select ~/dev.pem, line 1")).not.toBeChecked();
  await userEvent.click(within(screen.getByRole("toolbar")).getByRole("button", { name: "Remove from files" }));
  const dialog = within(await screen.findByRole("alertdialog", { name: "Remove 3 keys from 2 files?" }));
  expect(dialog.getByText("~/a/.env, line 1 and line 2")).toBeVisible();
  expect(calls.map(([c]) => c)).not.toContain("plugin:findings|remove_keys");
  await userEvent.click(dialog.getByRole("button", { name: "Remove 3 keys" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "~/b/.env, line 3" })).toBeNull());
  expect(calls).toContainEqual(["plugin:findings|remove_keys", { ids: [1, 2, 3] }]);
  expect(screen.getByRole("button", { name: "~/dev.pem, line 1" })).toBeVisible();
  expect(screen.queryByRole("toolbar")).toBeNull();
  expect(box("Select all")).toBeDisabled();
});

test("a removal that fails keeps the list and says why", async () => {
  refuse["plugin:findings|remove_keys"] = "Your home folder could not be read.";
  act(() => show(found));
  render(<Page go={go} />);
  await choose(/\.env\.staging/, "Remove from file");
  await userEvent.click(await screen.findByRole("button", { name: "Remove key" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Your home folder could not be read.");
  expect(screen.getByRole("button", { name: "~/code/acme-api/.env.staging, line 4" })).toBeVisible();
});

test("the worst findings come first, of one severity the surest, and a column sorts both ways", async () => {
  const at = (id: number, rule: string, sure: boolean): Finding => ({ ...KEY, id, lines: [id], rule, sure });
  found = report(
    at(1, "aws-access-key-id", true),
    at(2, "hard-coded-password", false),
    at(3, "mongodb-connection-string", false),
    at(4, "github-token", true),
    at(5, "aws-secret-access-key", true),
  );
  act(() => show(found));
  render(<Page go={go} />);
  const table = within(await screen.findByRole("table"));
  const lines = () => {
    const rows = table.getAllByRole("row").slice(1);
    return rows.map((r) => /Line (\d)/.exec(r.textContent!)![1]).join("");
  };
  expect(lines()).toBe("53421");
  expect(table.getByRole("columnheader", { name: "Severity" })).toHaveAttribute("aria-sort", "descending");
  for (const [column, direction, order] of [
    ["Severity", "ascending", "12453"],
    ["Confidence", "descending", "54132"],
    ["Type", "ascending", "15432"],
    ["File path", "ascending", "12345"],
    ["File path", "descending", "54321"],
    ["Severity", "descending", "53421"],
  ] as const) {
    await userEvent.click(table.getByRole("button", { name: column }));
    expect(table.getByRole("columnheader", { name: column })).toHaveAttribute("aria-sort", direction);
    expect(lines()).toBe(order);
  }
});

test("a severity says what a key opens", () => {
  for (const [name, rules] of Object.entries({
    Critical: ["private-key", "gcp-service-account", "password-in-url", "stripe-live-key", "okta-api-token"],
    High: ["openai-project-key", "npm-token", "google-api-key", "gcp-api-key", "gitlab-token", "n8n-public-api-key"],
    Medium: ["slack-webhook-url", "hard-coded-secret"],
    Low: ["paypal-client-id", "easypost-test-api-token", "mapbox-public-access-token", "azure-storage-account-name"],
  }))
    expect(rules.map((r) => severityOf(r).name)).toEqual(rules.map(() => name));
});

test("a clean computer has no findings, and folders left out are named", async () => {
  found = { ...report(), files: 1, folders: ["Desktop", "Documents"].map((name) => ({ name, added: false })) };
  act(() => show(found));
  render(<Page go={go} />);
  expect(await screen.findByText("No findings")).toBeVisible();
  expect(screen.getByText(/1 file read\. Desktop and Documents are not scanned\./)).toBeVisible();
});

test("the scan is read again when the user comes back to the window", async () => {
  act(() => show(report()));
  render(<Page go={go} />);
  await waitFor(() => expect(screen.getByRole("button", { name: "Scan again" })).toBeEnabled());
  found = report(PEM);
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(await screen.findByRole("button", { name: "~/dev.pem, line 1" })).toBeVisible();
  expect(calls.filter(([c]) => c === "plugin:findings|found").at(-1)?.[1]).toEqual({ again: false });
});

test("a key moves to the project and environment its file names, and its line leaves the list", async () => {
  const dialog = await openMove();
  expect(dialog.getByRole("combobox", { name: /Project/ })).toHaveTextContent("acme-api");
  await waitFor(() => expect(dialog.getByRole("combobox", { name: /Environment/ })).toHaveTextContent("staging"));
  expect(dialog.getByText("- STRIPE_KEY=••••••••")).toBeVisible();
  await userEvent.click(dialog.getByRole("button", { name: "Move key" }));

  const done = within(await screen.findByRole("dialog", { name: "Key moved" }));
  expect(done.getByText(/STRIPE_KEY is in acme-api \/ staging and no longer in/)).toBeVisible();
  expect(done.getByText(/replace the key at its provider/)).toBeVisible();
  expect(calls).toContainEqual([
    "plugin:findings|move_key",
    { id: 7, project: "prj_api", environment: "env_stg", name: "STRIPE_KEY" },
  ]);
  found = report(PEM);
  await userEvent.click(done.getByRole("button", { name: "Done" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByText(/\.env\.staging/)).toBeNull();
});

test("another project starts on an environment that is not production", async () => {
  const dialog = await openMove();
  await userEvent.click(dialog.getByRole("combobox", { name: /Project/ }));
  await userEvent.click(await screen.findByRole("option", { name: "acme-web" }));
  await waitFor(() => expect(dialog.getByRole("combobox", { name: /Environment/ })).toHaveTextContent("development"));
  await userEvent.click(dialog.getByRole("combobox", { name: /Environment/ }));
  await userEvent.click(await screen.findByRole("option", { name: "production" }));
  await userEvent.click(dialog.getByRole("button", { name: "Move key" }));
  await screen.findByRole("dialog", { name: "Key moved" });
  expect(calls).toContainEqual([
    "plugin:findings|move_key",
    { id: 7, project: "prj_web", environment: "env_wp", name: "STRIPE_KEY" },
  ]);
});

test("a name that is taken, empty or starts with a digit cannot be saved", async () => {
  const dialog = await openMove();
  await waitFor(() => expect(dialog.getByRole("button", { name: "Move key" })).toBeEnabled());
  const name = dialog.getByRole("textbox", { name: /Name/ });
  for (const bad of ["taken", " ", "1key"]) {
    await userEvent.clear(name);
    await userEvent.type(name, bad);
    expect(dialog.getByRole("button", { name: "Move key" })).toBeDisabled();
  }
  await userEvent.clear(name);
  await userEvent.type(name, "stripe live{Enter}");
  await screen.findByRole("dialog", { name: "Key moved" });
  expect(calls).toContainEqual(["plugin:findings|move_key", expect.objectContaining({ name: "STRIPE_LIVE" })]);
});

test("a refused move says why and keeps the form", async () => {
  refuse["plugin:findings|move_key"] = "You may not add secrets to this environment.";
  const dialog = await openMove();
  await waitFor(() => expect(dialog.getByRole("button", { name: "Move key" })).toBeEnabled());
  await userEvent.click(dialog.getByRole("button", { name: "Move key" }));
  expect(await dialog.findByText("You may not add secrets to this environment.")).toBeVisible();
  expect(dialog.getByRole("button", { name: "Move key" })).toBeEnabled();
});

test.each([
  ["waits_for_approval", "Waiting for approval", /is unchanged: remove the key from it once/],
  ["still_in_file", "Remove the key from the file", /could not be changed\. Remove the key from it yourself/],
] as const)("%s never reads as done", async (what, title, says) => {
  outcome = what;
  const dialog = await openMove();
  await waitFor(() => expect(dialog.getByRole("button", { name: "Move key" })).toBeEnabled());
  await userEvent.click(dialog.getByRole("button", { name: "Move key" }));
  expect(within(await screen.findByRole("dialog", { name: title })).getByText(says)).toBeVisible();
});

test("a workspace with no project says so instead of offering empty pickers", async () => {
  answers["/v1/projects"] = { items: [] };
  act(() => show(found));
  render(<Page go={go} />);
  await choose(/\.env\.staging/, "Move to workspace");
  expect(await screen.findByText("No projects yet")).toBeVisible();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("button", { name: "Move key" })).toBeNull();
});

test("projects that cannot be read say why", async () => {
  delete answers["/v1/projects"];
  act(() => show(found));
  render(<Page go={go} />);
  await choose(/\.env\.staging/, "Move to workspace");
  expect(await screen.findByText("Locksmith is starting")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Move key" })).toBeNull();
});

test("a rule's name reads as words", () => {
  expect(
    [
      "mongodb-connection-string",
      "github-token",
      "npm-token",
      "aws-access-key-id",
      "password-in-url",
      "private-key",
    ].map(kindOf),
  ).toEqual([
    "MongoDB connection string",
    "GitHub token",
    "npm token",
    "AWS access key ID",
    "Password in a connection string",
    "Private key",
  ]);
});

test("each type of finding has its own icon, and each family its own color", () => {
  const icons = {
    "slack-webhook-url": Webhook,
    "aws-secret-access-key": Cloud,
    "mongodb-connection-string": Database,
    "password-in-url": Database,
    "private-key": FileKey2,
    "hard-coded-password": RectangleEllipsis,
    "github-token": GitBranch,
    "hard-coded-secret": LockKeyhole,
    "stripe-live-key": KeyRound,
    "1password-secret-key": KeyRound,
    "sendbird-access-token": KeyRound,
    "cratesio-api-key": GitBranch,
  };
  expect(Object.keys(icons).map((rule) => lookOf(rule).icon)).toEqual(Object.values(icons));
  const families = [
    "stripe-live-key",
    "npm-token",
    "password-in-url",
    "private-key",
    "hard-coded-password",
    "hard-coded-secret",
  ];
  expect(new Set(families.map((rule) => lookOf(rule).color)).size).toBe(families.length);
});

const BLOCKED = { agent: "Codex", at: Date.now() - 60_000, times: 2 };
test("the list hears by itself what an agent tried, and says which agent", async () => {
  found = report(KEY);
  act(() => show(found));
  render(
    <>
      <Count />
      <Page go={go} />
    </>,
  );
  await waitFor(() => expect(calls.length).toBeGreaterThan(0));
  found = report({ ...KEY, blocked: BLOCKED }, PEM);
  await act(() => emit("findings"));
  expect(await screen.findByRole("status")).toHaveTextContent("2");
  expect(calls.filter(([c]) => c === "plugin:findings|found").at(-1)?.[1]).toEqual({ again: false });
  cleanup();
  render(<Item item="71" go={go} />);
  expect(await screen.findByText(/Codex,.*2 times in the last 30 days/)).toBeVisible();
});

test("a key that is in a file twice is one row that names both lines", async () => {
  const edits = ["STRIPE_KEY=••••••••", "PAY_KEY=••••••••"].map((before) => ({ before, after: null }));
  found = report({ ...KEY, lines: [4, 9], removes: 2, change: { name: "STRIPE_KEY", edits } });
  act(() => show(found));
  render(<Page go={go} />);
  const row = await screen.findByRole("button", { name: `${KEY.file}, lines 4 and 9` });
  expect(row).toHaveTextContent("Lines 4 and 9");
  await choose(/\.env\.staging/, "Remove from file");
  const ask = await screen.findByRole("alertdialog");
  expect(ask).toHaveTextContent("Stripe live key, lines 4 and 9.");
  await userEvent.click(within(ask).getByRole("button", { name: "Cancel" }));
  await choose(/\.env\.staging/, "Move to workspace");
  const move = await screen.findByRole("dialog", { name: "Move key to workspace" });
  for (const { before } of edits) expect(await within(move).findByText(`- ${before}`)).toBeVisible();
});

test("a folder that is not scanned can be added, and one the system keeps back says so", async () => {
  found = { ...report(), folders: ["Desktop", "Documents"].map((name) => ({ name, added: false })) };
  act(() => show(found));
  render(<Page go={go} />);
  const pick = async () => {
    await userEvent.click(screen.getByRole("button", { name: "Add folder" }));
    await userEvent.click(await screen.findByRole("menuitemcheckbox", { name: "Documents" }));
  };
  refuse["plugin:findings|add_folder"] = "Locksmith may not read this folder.";
  await pick();
  expect(await screen.findByRole("alert")).toHaveTextContent("Locksmith may not read this folder.");
  delete refuse["plugin:findings|add_folder"];
  await pick();
  expect(await screen.findByRole("button", { name: `${KEY.file}, line 4` })).toBeVisible();
  expect(screen.getByText(/Desktop is not scanned\./)).toBeVisible();
  expect(calls).toContainEqual(["plugin:findings|add_folder", { name: "Documents", on: true }]);
});

test("a key that was moved or removed is under Resolved and is not counted", async () => {
  const gone = { at: Date.now() - 60_000, watched: "yes" as const };
  found = {
    ...report(KEY),
    resolved: [
      { ...gone, page: 1, file: "~/a/.env", rule: "npm-token", name: "NPM_TOKEN", how: "moved" },
      { ...gone, page: 2, file: "~/dev.pem", rule: "private-key", name: null, how: "removed" },
    ],
  };
  act(() => show(found));
  render(
    <>
      <Count />
      <Page go={go} />
    </>,
  );
  expect(await screen.findByRole("status")).toHaveTextContent("1");
  await userEvent.click(screen.getByRole("tab", { name: "Resolved 2" }));
  const rows = within(await screen.findByRole("table"))
    .getAllByRole("row")
    .slice(1);
  expect(rows[0]).toHaveTextContent(/~\/a\/\.envNPM_TOKEN.*Moved to workspace/);
  expect(rows[1]).toHaveTextContent(/~\/dev\.pem.*Removed/);
  await userEvent.click(within(rows[1]!).getByRole("button", { name: "~/dev.pem" }));
  expect(go.mock.calls).toEqual([["findings/2"]]);
  act(() => show(report(KEY)));
  expect(await screen.findByText("Nothing resolved yet")).toBeVisible();
});
