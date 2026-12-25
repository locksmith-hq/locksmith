import { readFileSync } from "node:fs";
import type { ScanFinding } from "@locksmith/control-plane-client";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { paid, registerPaid } from "../paid";
import { setPermissions } from "../permissions";

const finding = (n: number, more: Partial<ScanFinding> = {}): ScanFinding => ({
  id: `fnd_${n}`,
  source_id: "scs_9",
  source: "acme/pay",
  rule: "github-token",
  path: "deploy/run me.sh",
  line: n,
  places: 1,
  confidence: "high",
  matches: [],
  state: "open",
  first_seen_at: "2026-12-20T08:00:00Z",
  last_seen_at: "2026-12-24T08:00:00Z",
  ...more,
});
const pay = {
  id: "scs_9",
  name: "acme/pay",
  handle: "lscan_abc",
  open_findings: 2,
  created_at: "2026-12-20T08:00:00Z",
};
const failed = (status: number, text: string) => Promise.reject(Object.assign(new Error(text), { status }));

/** The API, when a test turns it on; the sample data answers otherwise. */
let api: Record<string, (...a: never[]) => Promise<unknown>> | undefined;
vi.mock("../live", async (original) => ({
  ...(await original<typeof import("../live")>()),
  isLive: () => !!api,
  send: (f: (r: unknown) => Promise<unknown>) => f(api),
  emailOfUser: (id: string) => (id === "usr_ada" ? "ada@example.com" : undefined),
}));

const { pages } = await import("./security");
const { lineUrl, repositoryIn, ruleName, useShown, workflowFor } = await import("./security-data");
const { changed } = await import("../live-updates");

const open = (page: string, sub?: string) => {
  const Page = pages[`scan/${page}`]!;
  const say = vi.fn();
  const view = render(<Page sub={sub} say={say} />);
  return { ...view, say, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};
const rows = () => screen.findAllByRole("row").then((r) => r.slice(1));
const row = async (name: string) => (await screen.findByText(name)).closest("tr")!;
const pick = async (user: ReturnType<typeof userEvent.setup>, name: string, action: string) => {
  await user.click(await screen.findByRole("button", { name: `Actions for ${name}` }));
  await user.click(await screen.findByRole("menuitem", { name: action }));
};

beforeEach(() => useShown.set({ state: "open", search: "" }));
afterEach(() => {
  api = undefined;
  setPermissions(null);
});

test("a rule's id reads as a name, and a repository is known by its name or its address", () => {
  expect(ruleName("aws-access-token")).toBe("AWS access token");
  expect(ruleName("hard-coded-password")).toBe("Hard coded password");
  expect(ruleName("openai-api-key")).toBe("OpenAI API key");
  for (const t of [
    "acme/api",
    " https://github.com/acme/api.git ",
    "git@github.com:acme/api",
    "https://github.com/acme/api/",
  ])
    expect(repositoryIn(t)).toBe("acme/api");
  for (const t of ["acme", "https://example.com/acme/api", "acme/api/tree/main", ""])
    expect(repositoryIn(t)).toBeUndefined();
  expect(lineUrl(finding(3))).toBe("https://github.com/acme/pay/blob/HEAD/deploy/run%20me.sh#L3");
  expect(lineUrl(finding(3, { commit: "abc" }))).toContain("/blob/abc/");
});

test("findings are listed with where they are, and found by status, file and confidence", async () => {
  const { user } = open("findings");
  expect(await rows()).toHaveLength(6);
  expect(await row("Stripe live key")).toHaveTextContent("acme/billingsrc/charge.ts:42");
  expect(await row("Stripe live key")).toHaveTextContent("In 3 places");
  await user.type(screen.getByRole("searchbox", { name: "Search findings" }), "BOOTSTRAP");
  await waitFor(async () => expect(await rows()).toHaveLength(1));
  expect((await rows())[0]).toHaveTextContent("Private key");
  // By the name of the rule as it is shown.
  await user.clear(screen.getByRole("searchbox", { name: "Search findings" }));
  await user.type(screen.getByRole("searchbox", { name: "Search findings" }), "Stripe live");
  await waitFor(async () => expect((await rows())[0]).toHaveTextContent("Stripe live key"));
  expect(await rows()).toHaveLength(1);
  await user.click(screen.getByRole("radio", { name: /Resolved/ }));
  expect(await screen.findByText("No findings match")).toBeInTheDocument();
  await user.clear(screen.getByRole("searchbox", { name: "Search findings" }));
  expect(await screen.findByText("Rotated")).toBeInTheDocument();
});

test("a repository's open findings are one click away from it", async () => {
  const sources = open("sources");
  await sources.user.click(await screen.findByRole("link", { name: "2 open findings in acme/infra" }));
  sources.unmount();
  open("findings");
  const text = (await rows()).map((r) => r.textContent);
  expect(text).toHaveLength(2);
  for (const t of text) expect(t).toContain("acme/infra");
});

test("a finding is resolved with a reason, and reopened", async () => {
  const { user, say } = open("findings", "fnd_3");
  expect(await screen.findByRole("link", { name: "terraform/prod/main.tf:18" })).toHaveAttribute(
    "href",
    expect.stringMatching(/^https:\/\/github\.com\/acme\/infra\/blob\/[0-9a-f]{40}\/terraform\/prod\/main\.tf#L18$/),
  );
  expect(screen.getByRole("region", { name: "What to do" })).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Mark as resolved" }));
  const form = await screen.findByRole("form", { name: "Mark as resolved" });
  await user.click(within(form).getByRole("radio", { name: /Revoked/ }));
  await user.click(within(form).getByRole("button", { name: "Mark as resolved" }));
  expect(await screen.findByText(/Resolved \(revoked\)/)).toBeInTheDocument();
  expect(say).toHaveBeenLastCalledWith("Marked as resolved");
  expect(screen.queryByRole("region", { name: "What to do" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Reopen" }));
  expect(await screen.findByRole("button", { name: "Not a secret" })).toBeInTheDocument();
});

test("a finding that is gone, or cannot be read, says so", async () => {
  const gone = open("findings", "fnd_none");
  expect(await screen.findByText("No such finding")).toBeInTheDocument();
  gone.unmount();
  let up = false;
  api = { getScanFinding: () => (up ? Promise.resolve(finding(1)) : failed(500, "Down")) };
  const { user } = open("findings", "fnd_1");
  expect(await screen.findByText("The finding could not be read")).toBeInTheDocument();
  up = true;
  await user.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("region", { name: "Where it is" })).toBeInTheDocument();
});

test("a repository is added by its address, then shows the workflow to commit, with no secret in it", async () => {
  const { user, say } = open("sources");
  expect(await row("acme/mobile")).toHaveTextContent("Set up its workflow");
  await user.click(screen.getByRole("button", { name: "Add repository" }));
  const form = await screen.findByRole("form", { name: "Add a repository" });
  const name = within(form).getByRole("textbox", { name: /GitHub repository/ });
  await user.type(name, "acme{Enter}");
  expect(within(form).getByText(/Write it as owner\/name/)).toBeInTheDocument();
  await user.clear(name);
  await user.type(name, "acme/infra{Enter}");
  expect(await within(form).findByText("This repository is already scanned")).toBeInTheDocument();
  await user.clear(name);
  await user.type(name, "https://github.com/acme/docs{Enter}");
  const setup = await screen.findByRole("dialog", { name: "Scan acme/docs" });
  await within(setup).findByText(/lscan_sample6/);
  const file = setup.textContent!;
  expect(file).toContain("source: lscan_sample6");
  expect(file).toContain(`seal-key-sha256: "${"5e".repeat(32)}"`);
  expect(file).toContain("id-token: write");
  expect(file).toContain("control-plane-url: http://localhost:3000");
  await user.click(within(setup).getByRole("button", { name: "Done" }));
  expect(await row("acme/docs")).toBeInTheDocument();

  await pick(user, "acme/docs", "Remove");
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed acme/docs"));
  expect(screen.queryByText("acme/docs")).toBeNull();
});

test("the workflow gives the action in this repository every input it needs, and none it lacks", () => {
  const file = workflowFor("lscan_abc", "ab".repeat(32));
  const folder = /uses: locksmith-hq\/locksmith\/(\S+)@v\d+\.\d+\.\d+/.exec(file)![1]!;
  const action = readFileSync(`../../${folder}/action.yml`, "utf8");
  const inputs = action
    .slice(action.indexOf("\ninputs:\n") + 8, action.indexOf("\nruns:\n"))
    .split(/\n(?= {2}\S)/)
    .slice(1);
  const known = new Map(inputs.map((i) => [i.trim().split(":")[0]!, i.includes("required: true")]));
  const given = [...file.slice(file.indexOf(folder)).matchAll(/^ {10}([a-z0-9-]+): \S/gm)].map((m) => m[1]!);
  expect(given.filter((i) => !known.has(i))).toEqual([]);
  expect([...known].filter(([i, needed]) => needed && !given.includes(i))).toEqual([]);
  expect(known.size).toBeGreaterThan(2);
});

test("the workflow names the workspace's key only while found keys are compared and the key checks out", async () => {
  const digest = vi.fn(async () => "cd".repeat(32));
  const show = async (match_stored: boolean) => {
    api = {
      listScanSources: async () => [pay],
      getScanSettings: async () => ({ rules_off: [], ignore_paths: [], match_stored }),
      scanSealKeyDigest: digest,
    };
    const { user, unmount } = open("sources");
    await pick(user, "acme/pay", "Workflow file");
    const setup = await screen.findByRole("dialog", { name: "Scan acme/pay" });
    await within(setup).findByText(/lscan_abc/);
    const text = setup.textContent!;
    unmount();
    return text;
  };
  const off = await show(false);
  expect(off).not.toContain("seal-key-sha256");
  expect(off).toContain("is off in Rules, so this file does not send them");
  expect(digest).not.toHaveBeenCalled();
  const on = await show(true);
  expect(on).toContain(`seal-key-sha256: "${"cd".repeat(32)}"`);
  expect(on).not.toContain("is off in Rules");
  digest.mockImplementation(() => failed(400, "The key is not signed."));
  const unchecked = await show(true);
  expect(unchecked).not.toContain("seal-key-sha256");
  expect(unchecked).toContain("Setting that up failed: The key is not signed.");
});

test("a rule is found and turned off, and a path is ignored and scanned again", async () => {
  const { user, say } = open("rules");
  await user.type(await screen.findByRole("searchbox", { name: "Search rules" }), "github token");
  await user.click(screen.getByRole("switch", { name: "Look for GitHub token" }));
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("GitHub token is off from the next scan"));
  await user.clear(screen.getByRole("searchbox", { name: "Search rules" }));
  await user.click(screen.getByRole("radio", { name: /^Off/ }));
  expect((await rows()).map((r) => r.textContent)).toEqual([
    expect.stringContaining("github-token"),
    expect.stringContaining("ipstack-api-key"),
  ]);
  await user.click(screen.getByRole("switch", { name: "Look for GitHub token" }));
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("GitHub token is on from the next scan"));

  await user.type(screen.getByRole("textbox", { name: "Path to ignore" }), " vendor/** {Enter}");
  const paths = screen.getByRole("list", { name: "Ignored paths" });
  expect(await within(paths).findByText("vendor/**")).toBeInTheDocument();
  await pick(user, "vendor/**", "Stop ignoring");
  await waitFor(() => expect(within(paths).queryByText("vendor/**")).toBeNull());
});

test("a workspace that scans nothing yet starts at adding a repository", async () => {
  api = { listScanSources: async () => [], listScanFindings: async () => ({ items: [] }) };
  const findings = open("findings");
  expect(await screen.findByRole("link", { name: "Add a repository" })).toHaveAttribute("href", "#/app/scan/sources");
  findings.unmount();
  open("sources");
  expect(await screen.findByText("No repository is scanned yet")).toBeInTheDocument();
  expect(screen.getAllByRole("button", { name: "Add repository" })).toHaveLength(1);
});

test("older findings come a page at a time, and a new report is read by itself", async () => {
  const asked = vi.fn();
  let down = false;
  let items = [finding(1), finding(2)];
  api = {
    listScanSources: async () => [pay],
    listScanFindings: async (q: { cursor?: string }) => {
      asked(q);
      if (down) throw new Error("Try again later");
      return q.cursor ? { items: [finding(3)], next: null } : { items, next: "more" };
    },
  };
  const { user, say } = open("findings");
  expect(await rows()).toHaveLength(2);
  down = true;
  await user.click(screen.getByRole("button", { name: "Show older findings" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Try again later"));
  expect(await rows()).toHaveLength(2);
  down = false;
  await user.click(screen.getByRole("button", { name: "Show older findings" }));
  await waitFor(async () => expect(await rows()).toHaveLength(3));
  expect(asked).toHaveBeenLastCalledWith({ state: "open", limit: 50, cursor: "more" });
  expect(screen.queryByRole("button", { name: "Show older findings" })).toBeNull();
  // The older page is read again too.
  items = [finding(4)];
  act(() => changed("syncs"));
  await waitFor(async () => expect(await rows()).toHaveLength(2), { timeout: 5000 });
}, 20_000);

test("findings on screen stay when they cannot be read again", async () => {
  let down = false;
  const asked = vi.fn();
  api = {
    listScanSources: async () => [pay],
    listScanFindings: async () => {
      asked();
      if (down) throw new Error("Try again later");
      return { items: [finding(1), finding(2)], next: null };
    },
  };
  const { say } = open("findings");
  expect(await rows()).toHaveLength(2);
  down = true;
  asked.mockClear();
  act(() => changed("syncs"));
  await waitFor(() => expect(asked).toHaveBeenCalled(), { timeout: 5000 });
  expect(await rows()).toHaveLength(2);
  expect(say).not.toHaveBeenCalled();
}, 20_000);

test("a change to the rules keeps what someone else changed meanwhile", async () => {
  let kept = { rules_off: [] as string[], ignore_paths: ["vendor/**"] };
  api = { getScanSettings: async () => kept, setScanSettings: async (next: typeof kept) => (kept = next) };
  const { user, say } = open("rules");
  await user.type(await screen.findByRole("searchbox", { name: "Search rules" }), "stripe-live-key");
  kept = { rules_off: ["a-rule-of-tomorrow"], ignore_paths: ["vendor/**", "docs/**"] };
  await user.click(screen.getByRole("switch", { name: "Look for Stripe live key" }));
  await waitFor(() => expect(say).toHaveBeenCalled());
  expect(kept).toEqual({
    rules_off: ["a-rule-of-tomorrow", "stripe-live-key"],
    ignore_paths: ["vendor/**", "docs/**"],
  });
});

test("a finding names who closed it, also after they left", async () => {
  const closed = { state: "resolved", reason: "rotated", decided_at: "2026-12-21T08:00:00Z" };
  api = {
    getScanFinding: async (id: string) =>
      finding(1, { ...closed, decided_by: id === "fnd_1" ? "usr_ada" : "usr_gone" } as Parameters<typeof finding>[1]),
  };
  const one = open("findings", "fnd_1");
  expect(await screen.findByText(/ada@example\.com/)).toBeInTheDocument();
  one.unmount();
  open("findings", "fnd_2");
  expect(await screen.findByText(/Former user/)).toBeInTheDocument();
  expect(screen.queryByText(/usr_gone/)).toBeNull();
});

test("a refused change says why and changes nothing", async () => {
  api = {
    getScanFinding: async () => finding(1),
    decideScanFinding: () => failed(409, "Changes are paused"),
    listScanSources: async () => [pay],
    deleteScanSource: () => failed(409, "Changes are paused"),
    getScanSettings: async () => ({ rules_off: ["a-rule-of-tomorrow"], ignore_paths: [] }),
    setScanSettings: () => failed(409, "Changes are paused"),
  };
  const one = open("findings", "fnd_1");
  await one.user.click(await screen.findByRole("button", { name: "Not a secret" }));
  const form = await screen.findByRole("form", { name: "Mark as not a secret" });
  await one.user.click(within(form).getByRole("button", { name: "Mark as not a secret" }));
  expect(await within(form).findByText("Changes are paused")).toBeInTheDocument();
  one.unmount();

  const sources = open("sources");
  await pick(sources.user, "acme/pay", "Remove");
  await sources.user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(sources.say).toHaveBeenCalledWith("Changes are paused"));
  expect(screen.getByText("acme/pay")).toBeInTheDocument();
  sources.unmount();

  const rules = open("rules");
  expect(await screen.findByText(/Every file is scanned/)).toBeInTheDocument();
  await rules.user.click(screen.getByRole("radio", { name: /^Off/ }));
  const rule = screen.getByRole("switch", { name: "Look for A rule of tomorrow" });
  await rules.user.click(rule);
  await waitFor(() => expect(rules.say).toHaveBeenCalledWith("Changes are paused"));
  expect(rule).not.toBeChecked();
});

test("what cannot be read can be asked again", async () => {
  let up = false;
  const or = (v: unknown) => () => (up ? Promise.resolve(v) : failed(500, "Down"));
  api = {
    listScanSources: or([pay]),
    listScanFindings: or({ items: [finding(1)] }),
    getScanSettings: or({ rules_off: [], ignore_paths: [] }),
  };
  for (const [page, what] of [
    ["findings", "findings"],
    ["sources", "repositories"],
    ["rules", "rules"],
  ] as const) {
    up = false;
    const view = open(page);
    expect(await screen.findByText(`The ${what} could not be read`)).toBeInTheDocument();
    up = true;
    await view.user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await rows()).not.toHaveLength(0);
    view.unmount();
  }
});

test("a user who only views changes nothing, and one without the permission sees nothing", async () => {
  setPermissions(["scanning.view"]);
  api = {
    listScanSources: async () => [pay],
    getScanFinding: async () =>
      finding(1, { state: "resolved", reason: "rotated", decided_by: "usr_ada", decided_at: "2026-12-24T08:00:00Z" }),
    getScanSettings: async () => ({ rules_off: [], ignore_paths: ["dist/"] }),
  };
  const sources = open("sources");
  expect(await row("acme/pay")).toHaveTextContent("Never");
  expect(screen.queryByRole("button", { name: "Add repository" })).toBeNull();
  expect(screen.queryByRole("button", { name: /^Actions for/ })).toBeNull();
  sources.unmount();
  const one = open("findings", "fnd_1");
  expect(await screen.findByText(/ada@example\.com/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Reopen" })).toBeNull();
  one.unmount();
  const rules = open("rules");
  expect(await screen.findByText("dist/")).toBeInTheDocument();
  expect(screen.queryByRole("textbox", { name: "Path to ignore" })).toBeNull();
  for (const s of screen.getAllByRole("switch")) expect(s).toBeDisabled();
  rules.unmount();

  setPermissions([]);
  open("findings");
  expect(screen.getByText("You do not have access to this page")).toBeInTheDocument();
});

const match = (name: string, current: boolean, version = 3) => ({
  secret_id: `sec_${name}`,
  name,
  project_id: "prj_1",
  project: "Web App",
  environment_id: "env_1",
  environment: "production",
  current,
  version,
});

test("a key that is a stored secret says which one, and whether it is in use", async () => {
  const items = [
    finding(1, { stored: "current", matches: [match("PAY_KEY", true), match("PAY_COPY", true), match("WAS", false)] }),
    finding(2, { stored: "old", matches: [match("OLD_KEY", false)] }),
    finding(3, { stored: "current" }),
    finding(4),
    finding(5, { stored: "current", matches: [match("SEEN", false)] }),
  ];
  api = {
    listScanSources: async () => [pay],
    listScanFindings: async () => ({ items, next: null }),
    getScanFinding: async (id: string) => items.find((f) => f.id === id),
  };
  const list = open("findings");
  const [one, two, three, four] = await rows();
  expect(one).toHaveTextContent("In use: PAY_KEY and 1 more");
  expect(two).toHaveTextContent("Old value of OLD_KEY");
  // One this user may not open has no name here.
  expect(three).toHaveTextContent("In use: a stored secret");
  expect(four).not.toHaveTextContent(/In use|Old value/);
  list.unmount();

  const first = open("findings", "fnd_1");
  const where = await screen.findByRole("region", { name: "Where it is" });
  expect(within(where).getByRole("link", { name: "Web App / production / PAY_KEY" })).toHaveAttribute(
    "href",
    "#/secrets/Web%20App/secrets/production",
  );
  expect(where).toHaveTextContent("version 3, replaced since");
  expect(screen.getByRole("region", { name: "What to do" })).toHaveTextContent("new version of the secret");
  first.unmount();
  const second = open("findings", "fnd_2");
  expect(await screen.findByRole("region", { name: "What to do" })).toHaveTextContent(
    "A newer value is stored already",
  );
  second.unmount();
  const third = open("findings", "fnd_3");
  expect(await screen.findByText("You do not have access to it.")).toBeInTheDocument();
  third.unmount();
  // The one in use is hidden, and only an old one shows.
  open("findings", "fnd_5");
  expect(await screen.findByText(/current version of a secret you do not have access to/)).toBeInTheDocument();
});

test("comparing with stored secrets is on until it is turned off, and only that changes", async () => {
  const setScanSettings = vi.fn(async (body: object) => body);
  const saved = { rules_off: ["a-rule"], ignore_paths: ["x/"], match_stored: true };
  api = { getScanSettings: async () => saved, setScanSettings: setScanSettings as never };
  const { user, say } = open("rules");
  const compare = await screen.findByRole("switch", { name: "Compare found keys with stored secrets" });
  expect(compare).toBeChecked();
  await user.click(compare);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Found keys are not compared any more"));
  expect(setScanSettings).toHaveBeenCalledWith({ ...saved, match_stored: false });
  expect(compare).not.toBeChecked();
  // Files copied before do not name the key, so the next step is said.
  await user.click(compare);
  await waitFor(() => expect(say).toHaveBeenLastCalledWith(expect.stringContaining("Copy each workflow file")));
});

test("a build that rotates leaked secrets adds its setting beside comparing", async () => {
  api = { getScanSettings: async () => ({ rules_off: [], ignore_paths: [], match_stored: false }) };
  registerPaid({
    pages: { "scan/rotate": ({ comparing }: { comparing: boolean }) => <p>Rotates, comparing {String(comparing)}</p> },
  });
  try {
    open("rules");
    expect(await screen.findByText("Rotates, comparing false")).toBeInTheDocument();
  } finally {
    delete paid.pages["scan/rotate"];
  }
});
