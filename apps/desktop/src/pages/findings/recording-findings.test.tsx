// "Recording findings" on the page of a finding: how agents came to the secret, out of the recordings of this computer.
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp } from "../../app-mock";
import { Item } from ".";
import { told } from "../recordings/sample";
import { show, type Finding } from "./store";

const ENV = "/Users/dana/code/shop/.env";
const KEY: Finding = {
  id: 7,
  page: 71,
  file: "~/code/shop/.env",
  lines: [4],
  rule: "github-pat",
  sure: true,
  modified: null,
  ignore: null,
  repository: "shop",
  change: { name: "GH_TOKEN", edits: [] },
  removes: 1,
  since: null,
  blocked: null,
  watched: "yes",
};
const NOW = Date.UTC(2026, 11, 20, 10);
const REPORT = { at: NOW, files: 1, folders: [], findings: [KEY], resolved: [] };
const iso = (ms: number) => new Date(ms).toISOString();
type Did = { outcome: string; what: string; from: string[]; at: number };
const did = (outcome: string, what: string, at: number, from: string[] = []): Did => ({ outcome, what, from, at });

let recorded: { id: string; agent: string; secrets: Did[] }[];
/** The lines of each recording. */
let lines: Record<string, object[]>;
let asked: string[];
const go = vi.fn();

/** A command that had the secret of the file and then reached a site. */
const sends = (site: string, name = "GH_TOKEN") => [
  { pid: 1, do: "start", child: 2 },
  { pid: 2, do: "args", args: ["python3", "send.py"] },
  { pid: 2, do: "secret_read", path: ENV, program: "python3" },
  { pid: 2, do: "connect", to: "192.0.2.1:443", proto: "tcp", host: site },
  { pid: 2, do: "may_send", to: "192.0.2.1:443", host: site, holds: [ENV], secrets: [{ name, from: ENV, line: 4 }] },
  { pid: 2, do: "end", code: 0, signal: 0 },
];

beforeEach(() => {
  asked = [];
  lines = {};
  recorded = [];
  go.mockClear();
  mockApp((command, args) => {
    const { conversation } = (args ?? {}) as { conversation?: string };
    if (command === "api") return { status: 200, body: JSON.stringify({ features: [] }) };
    if (command === "plugin:findings|found") return REPORT;
    if (command === "plugin:findings|refused") return [];
    if (command === "plugin:recordings|recorded_here")
      return recorded.map((r) => ({ folder: "", began: NOW, last: NOW, ...r }));
    if (command === "plugin:recordings|recordings_list")
      return told(
        recorded.map((r) => ({
          id: r.id,
          name: r.id,
          lines: 7,
          agent: r.agent,
          began_at: iso(NOW),
          last_at: iso(NOW + 3_600_000),
          conversation: { body: r.id },
        })),
      );
    if (command === "plugin:recordings|recording_about" || command === "plugin:recordings|recording_page") {
      asked.push(conversation ?? "");
      const begin = { pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" };
      const all = [begin, ...(lines[conversation!] ?? [])].map((row, i) =>
        JSON.stringify({ t: NOW * 1e6 + i * 60e9, ...row }),
      );
      return { body: all.join("\n"), next: null };
    }
    return null;
  });
  act(() => show(REPORT));
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

const section = async () => {
  render(<Item item="71" go={go} />);
  const found = await screen.findByRole("region", { name: "Recording findings" });
  await waitFor(() => expect(within(found).queryByRole("status")).toBeNull());
  return within(found);
};

test("the same way to a secret in two recordings is one case, which opens to every step of it", async () => {
  recorded = ["c1", "c2"].map((id, i) => ({
    id,
    agent: "Codex",
    secrets: [did("read", ENV, NOW - i * 1000)],
  }));
  lines = { c1: sends("paste.example"), c2: sends("paste.example") };
  const list = await section();
  const [row, ...more] = list.getAllByRole("listitem");
  expect(more).toEqual([]);
  expect(row).toHaveTextContent(/python3 send\.py.*paste\.example.*Not a GitHub host.*2 recordings, last/);
  await userEvent.click(within(row!).getByRole("button", { name: /paste\.example/ }));
  const steps = within(row!).getAllByRole("term");
  expect(steps.map((s) => [s.textContent, s.nextElementSibling!.textContent])).toEqual([
    ["Agent", "Codex"],
    ["Started by", "python3 send.py"],
    ["Process", "python3 send.py"],
    ["Read", "~/code/shop/.env, line 4"],
    ["Then connected to", "paste.example"],
  ]);
  await userEvent.click(within(row!).getByRole("button", { name: "View in recording" }));
  expect(go).toHaveBeenCalledWith("recordings/c1");
});

test("the same way is one case whichever sub-agents went it, as their ids are new in every recording", async () => {
  recorded = ["c1", "c2"].map((id, i) => ({ id, agent: "Codex", secrets: [did("read", ENV, NOW - i * 1000)] }));
  const by = (sub: string) => [
    {
      pid: 1,
      do: "call",
      phase: "asked",
      tool: "Bash",
      id: sub,
      asks: ["python3 send.py"],
      sub: { id: sub, kind: "a" },
    },
    ...sends("paste.example"),
  ];
  // Two of them in the first recording.
  lines = { c1: [...by("x1"), ...by("x2")], c2: by("y1") };
  const list = await section();
  expect(list.getAllByRole("listitem")).toHaveLength(1);
  expect(list.getByRole("listitem")).toHaveTextContent("2 recordings, last");
});

test("another secret of the same file is not of this finding, and nothing shows when nothing is left", async () => {
  recorded = [{ id: "c1", agent: "Codex", secrets: [did("read", ENV, NOW)] }];
  lines = { c1: sends("paste.example", "OTHER") };
  render(<Item item="71" go={go} />);
  await waitFor(() => expect(asked).toContain("c1"));
  await waitFor(() => expect(screen.queryByRole("region", { name: "Recording findings" })).toBeNull());
});

test("what the lines no longer tell is told by the recording's summary", async () => {
  recorded = [
    { id: "c1", agent: "Codex", secrets: [did("read", ENV, NOW), did("sent", "api.github.com", NOW, [ENV])] },
  ];
  const list = await section();
  expect(list.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
    expect.stringMatching(/^Codexapi\.github\.com/),
    expect.stringMatching(/^CodexLocal/),
  ]);
  // A GitHub token that went to GitHub is the token doing its work.
  expect(list.queryByText(/^Not a/)).toBeNull();
});

test("only the newest recordings are opened, and the page says so", async () => {
  recorded = Array.from({ length: 13 }, (_, i) => ({
    id: `c${i}`,
    agent: `Agent ${i}`,
    secrets: [did("read", ENV, NOW - i * 1000)],
  }));
  const list = await section();
  expect(list.getByText("From the 10 most recent of 13 recordings that involve this file.")).toBeVisible();
  expect(list.getAllByRole("listitem")).toHaveLength(5);
  await userEvent.click(list.getByRole("button", { name: "Show all 10" }));
  expect(list.getAllByRole("listitem")).toHaveLength(10);
});

test("a read is told although only the block of the same file is in the lines", async () => {
  recorded = [{ id: "c1", agent: "Codex", secrets: [did("read", ENV, NOW), did("blocked", ENV, NOW)] }];
  lines = { c1: [{ pid: 1, do: "secret_read", path: ENV, program: "cat", refused: true, by: "Locksmith" }] };
  const list = await section();
  expect(list.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
    expect.stringMatching(/Local/),
    expect.stringMatching(/Blocked/),
  ]);
});
