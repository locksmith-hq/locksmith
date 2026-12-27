import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { Cloud, Database, FileKey2, GitBranch, KeyRound, LockKeyhole, RectangleEllipsis, Webhook } from "lucide-react";
import { kindOf, lookOf } from "./kind";
import { Page, useCount } from "./index";
import { severityOf } from "./severity";
import { show, type Finding, type Kept, type Outcome, type Report } from "./store";

const KEY: Finding = {
  id: 7,
  file: "~/code/acme-api/.env.staging",
  lines: [4],
  rule: "stripe-live-key",
  sure: true,
  modified: Date.now() - 3 * 86_400_000,
  ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.staging stripe-live-key" },
  repository: "acme_api",
  change: { name: "STRIPE_KEY", edits: [{ before: "STRIPE_KEY=••••••••", after: null }] },
  removes: 1,
  tried: null,
  kind: "key",
};
const PEM: Finding = {
  ...KEY,
  id: 8,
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
const report = (...findings: Finding[]): Report => ({ at: Date.now(), files: 3, left_out: [], findings });

let found: Report;
let outcome: Outcome;
let refuse: Record<string, string>;
let answers: Record<string, unknown>;
let kept: Kept[];
let calls: [string, unknown][];

const environment = (id: string, name: string, production = false) => ({ id, name, production });

beforeEach(() => {
  found = report(KEY, PEM);
  outcome = "moved";
  refuse = {};
  kept = [];
  calls = [];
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
      if (command === "plugin:findings|move_key") return { outcome, report: report(PEM) };
      if (command === "plugin:findings|remove_keys") {
        const { ids } = args as { ids: number[] };
        if (!kept.length) found = report(...found.findings.filter((f) => !ids.includes(f.id)));
        return { kept, report: found };
      }
      if (command === "plugin:findings|open_file") return undefined;
      if (command === "plugin:findings|dismiss") {
        found = report(...found.findings.filter((f) => f.id !== (args as { id: number }).id));
        return found;
      }
      if (command === "plugin:findings|scan_file") {
        const { id } = args as { id: number };
        found = report(...found.findings.map((f) => (f.id === id ? { ...KEY, id, file: f.file, lines: [2] } : f)));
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
  render(<Page />);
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
      <Page />
    </>,
  );
  expect(await screen.findByText("Your home folder could not be read.")).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("none");
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Scan again" }));
  const rows = within(await screen.findByRole("table")).getAllByRole("row");
  expect(rows[0]).toHaveTextContent("File pathTypeConfidenceSeverityActions");
  expect(rows[1]).toHaveTextContent("~/code/acme-api/.env.stagingLine 4Stripe live keyHighCritical");
  expect(rows[2]).toHaveTextContent("~/dev.pemLine 1Private keyMediumCritical");
  expect(screen.getByRole("status")).toHaveTextContent("2");
  expect(screen.queryByText("Your home folder could not be read.")).toBeNull();
  expect(calls.at(-1)).toEqual(["plugin:findings|found", { again: true }]);
});

test("a finding opens to show what is known about it, and closes again", async () => {
  act(() => show(found));
  render(<Page />);
  const row = await screen.findByRole("button", { name: /^~.*\.env\.staging/ });
  expect(row).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByText("Rule")).toBeNull();
  await userEvent.click(row);
  const open = within(screen.getByRole("region", { name: /\.env\.staging/ }));
  for (const says of ["STRIPE_KEY", "STRIPE_KEY=••••••••", "acme_api", "stripe-live-key", "3d ago"])
    expect(open.getByText(says)).toBeVisible();
  expect(open.getByText(/^Critical: it opens/)).toBeVisible();
  expect(open.getByText(/^High/)).toBeVisible();
  expect(open.getByText("/.env.staging stripe-live-key")).toBeVisible();

  // Another one opens beside it. This one has less to say.
  await userEvent.click(screen.getByRole("button", { name: /^~.*dev\.pem/ }));
  const pem = within(screen.getByRole("region", { name: /dev\.pem/ }));
  expect(pem.getByText(/^Medium/)).toBeVisible();
  expect(pem.getByText(/remove it yourself/)).toBeVisible();
  for (const absent of ["Name", "Repository", "File changed", /Not a key/]) expect(pem.queryByText(absent)).toBeNull();

  await userEvent.click(row);
  expect(row).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByText("acme_api")).toBeNull();
});

test("a finding offers only what can be done with it, in its menu and under its details", async () => {
  found = report(KEY, { ...PEM, removes: 5 }, { ...PEM, id: 9, file: "~/odd.pem" });
  act(() => show(found));
  render(<Page />);
  for (const [file, actions] of [
    [/\.env\.staging/, ["Move to workspace", "Open file", "Remove from file"]],
    [/dev\.pem/, ["Open file", "Remove from file"]],
    [/odd\.pem/, ["Open file"]],
  ] as const) {
    await userEvent.click(await screen.findByRole("button", { name: new RegExp(`^Actions for .*${file.source}`) }));
    expect((await screen.findAllByRole("menuitem")).map((i) => i.textContent)).toEqual(actions);
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: new RegExp(`^~.*${file.source}`) }));
    const open = within(screen.getByRole("region", { name: file }));
    for (const name of actions) expect(open.getByRole("button", { name })).toBeVisible();
  }
});

test("a finding's file opens, and one that cannot says why beside it", async () => {
  act(() => show(found));
  render(<Page />);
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
  render(<Page />);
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
  render(<Page />);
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
  render(<Page />);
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
  render(<Page />);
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
  found = { ...report(), files: 1, left_out: ["Desktop", "Documents"] };
  act(() => show(found));
  render(<Page />);
  expect(await screen.findByText("No findings")).toBeVisible();
  expect(
    screen.getByText(
      /1 file read\. Files agents try to read are added by themselves\. Desktop and Documents are not scanned\./,
    ),
  ).toBeVisible();
});

test("the scan is read again when the user comes back to the window", async () => {
  act(() => show(report()));
  render(<Page />);
  await waitFor(() => expect(screen.getByRole("button", { name: "Scan again" })).toBeEnabled());
  found = report(PEM);
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(await screen.findByRole("button", { name: "~/dev.pem, line 1" })).toBeVisible();
  expect(calls.at(-1)).toEqual(["plugin:findings|found", { again: false }]);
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
  render(<Page />);
  await choose(/\.env\.staging/, "Move to workspace");
  expect(await screen.findByText("No projects yet")).toBeVisible();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("button", { name: "Move key" })).toBeNull();
});

test("projects that cannot be read say why", async () => {
  delete answers["/v1/projects"];
  act(() => show(found));
  render(<Page />);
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

const TRIED = { agent: "Codex", at: Date.now() - 60_000, times: 2 };
const UNREAD: Finding = {
  ...PEM,
  id: 10,
  file: "~/Documents/.env",
  lines: [],
  rule: "secret-file",
  kind: "unread_file",
};

test("the list hears by itself what an agent tried, and says which agent", async () => {
  found = report(KEY);
  act(() => show(found));
  render(
    <>
      <Count />
      <Page />
    </>,
  );
  await waitFor(() => expect(calls.length).toBeGreaterThan(0));
  expect(screen.queryByText(/tried to use it/)).toBeNull();
  found = report({ ...KEY, tried: TRIED }, { ...UNREAD, tried: TRIED });
  await act(() => emit("findings"));
  expect(await screen.findByRole("status")).toHaveTextContent("2");
  expect(calls.at(-1)).toEqual(["plugin:findings|found", { again: false }]);
  const row = screen.getByRole("button", { name: /^~.*\.env\.staging/ });
  expect(screen.getAllByText(/^Codex tried to use it/)).toHaveLength(2);
  await userEvent.click(row);
  expect(within(screen.getByRole("region")).getByText(/Codex,.*2 times in the last 30 days/)).toBeVisible();
  expect(screen.getByRole("button", { name: "~/Documents/.env" })).toHaveTextContent("Not scanned");
});

test("a file without a known key can be opened and dismissed, not removed from", async () => {
  found = report(UNREAD, KEY);
  act(() => show(found));
  render(<Page />);
  await userEvent.click(await screen.findByRole("button", { name: UNREAD.file }));
  const details = within(screen.getByRole("region"));
  expect(details.getByText(/this folder is not scanned$/)).toBeVisible();
  expect(details.getAllByRole("button").map((b) => b.textContent)).toEqual(["Scan file", "Open file", "Dismiss"]);
  expect(screen.getByRole("checkbox", { name: `Select ${UNREAD.file}` })).toBeDisabled();
  await userEvent.click(details.getByRole("button", { name: "Dismiss" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: UNREAD.file })).toBeNull());
  expect(calls).toContainEqual(["plugin:findings|dismiss", { id: 10 }]);
});

test("a file in a folder that is not scanned is scanned when the user asks, or it says why not", async () => {
  found = report(UNREAD);
  act(() => show(found));
  render(<Page />);
  refuse["plugin:findings|scan_file"] = "Locksmith may not read this file.";
  await choose(/Documents/, "Scan file");
  expect(await screen.findByRole("alert")).toHaveTextContent("Locksmith may not read this file.");
  delete refuse["plugin:findings|scan_file"];
  await choose(/Documents/, "Scan file");
  expect(await screen.findByRole("button", { name: `${UNREAD.file}, line 2` })).toHaveTextContent("Line 2");
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a key that is in a file twice is one row that names both lines", async () => {
  const edits = ["STRIPE_KEY=••••••••", "PAY_KEY=••••••••"].map((before) => ({ before, after: null }));
  found = report({ ...KEY, lines: [4, 9], removes: 2, change: { name: "STRIPE_KEY", edits } });
  act(() => show(found));
  render(<Page />);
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
