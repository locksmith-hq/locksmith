import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { forget } from "../../lib/bridge";
import { Item, Page } from "./index";
import { lookOfSecret, secretOf, type About, type Saved } from "./saved";
import type { Finding } from "./store";

const AT = Date.now() - 60_000;
const STRIPE: Saved = {
  key: "k1",
  name: "STRIPE_KEY",
  kind: "stripe-live-key",
  from: "/Users/dana/code/shop/.env",
  path: "/private/tmp/tmp.x1",
  at: AT,
  state: "deleted",
  gone_at: AT + 4000,
  moved_to: null,
  program: "cp",
  agent: "Claude Code",
  folder: "/Users/dana/code/shop",
  recording: "one",
  title: "Fix the shop",
  dismissed: false,
};
const GITHUB: Saved = {
  ...STRIPE,
  key: "k2",
  name: "",
  kind: "github-token",
  from: "",
  path: "/tmp/gh.json",
  state: "there",
  gone_at: null,
  title: null,
};
const OLD: Saved = { ...GITHUB, key: "k3", kind: "", path: "/tmp/old", state: "deleted" };
const FINDING = {
  id: 1,
  page: 41,
  file: "~/code/shop/.env",
  lines: [2],
  rule: "stripe-live-key",
  change: { name: "STRIPE_KEY", edits: [] },
} as unknown as Finding;

let saved: Saved[] | null;
let about: About;
let refuse: string | undefined;
let findings: Finding[];
let opened: unknown[];
const go = vi.fn();

beforeEach(() => {
  saved = [STRIPE, GITHUB, OLD];
  refuse = undefined;
  findings = [];
  opened = [];
  about = {
    size: 40,
    text: "PORT=3000\nSTRIPE_KEY=[REDACTED]\n",
    events: [
      { at: AT, did: "created", other: null, program: "cp", command: "cp /Users/dana/code/shop/.env /tmp/a" },
      { at: AT + 1000, did: "renamed", other: "/private/tmp/tmp.x1", program: "mv", command: "" },
      { at: AT + 4000, did: "deleted", other: null, program: "", command: "" },
    ],
  };
  go.mockClear();
  forget();
  mockIPC(
    (command, args) => {
      if (command === refuse) throw { kind: "unavailable", message: "That did not work." };
      if (command === "plugin:recordings|temporary_here") return saved;
      if (command === "plugin:recordings|temporary_file") return about;
      if (command === "plugin:recordings|temporary_dismiss") {
        const { keys, on } = args as { keys: string[]; on: boolean };
        saved = saved!.map((s) => (keys.includes(s.key) ? { ...s, dismissed: on } : s));
        return undefined;
      }
      if (command === "plugin:recordings|temporary_remove") {
        const { key } = args as { key: string };
        saved = saved!.map((s) => (s.key === key ? { ...s, state: "removed" } : s));
        return undefined;
      }
      if (command === "plugin:recordings|temporary_open") return void opened.push(args);
      if (command === "plugin:findings|found") return { at: AT, files: 1, folders: [], findings, resolved: [] };
      if (command === "plugin:findings|refused") return [];
      return null;
    },
    { shouldMockEvents: true },
  );
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const press = async (name: string | RegExp) => userEvent.click(await screen.findByRole("button", { name }));
async function openTab() {
  render(<Page go={go} />);
  await userEvent.click(await screen.findByRole("tab", { name: /^Temporary/ }));
}
const names = () =>
  screen
    .queryAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("button")[0]!.getAttribute("aria-label"));

test("the tab lists each secret with its recording and what became of the file", async () => {
  await openTab();
  const row = (await screen.findByRole("button", { name: "STRIPE_KEY in /tmp/tmp.x1" })).closest("tr")!;
  const cell = (r: HTMLElement, column: string) =>
    r.children[screen.getAllByRole("columnheader").findIndex((h) => h.textContent === column)];
  expect(row).toHaveTextContent("From .env");
  expect(within(row).getByText("From .env")).toHaveAttribute("title", "~/code/shop/.env");
  expect(row).toHaveTextContent("Claude Code in shop");
  expect(cell(row, "Status")).toHaveTextContent("Deletedafter 4s");
  expect(cell(row, "Temporary file")).toHaveTextContent("tmp.x1/tmp");
  expect(screen.getByRole("tab", { name: /^Temporary/ })).toHaveTextContent("3");
  const github = screen.getByRole("button", { name: "GitHub token in /tmp/gh.json" }).closest("tr")!;
  expect(github).toHaveTextContent("Recognized by its format");
  expect(cell(github, "Status")).toHaveTextContent("Still there");
  const old = screen.getByRole("button", { name: "Unknown secret in /tmp/old" }).closest("tr")!;
  expect(old).toHaveTextContent("Its name was not recorded");

  await userEvent.click(within(row).getByRole("button", { name: "Fix the shop" }));
  expect(go).toHaveBeenLastCalledWith("recordings/one");
  await userEvent.click(within(row).getByText("after 4s"));
  expect(go).toHaveBeenLastCalledWith("findings/temporary-k1");
  await userEvent.click(screen.getByRole("button", { name: "GitHub token in /tmp/gh.json" }));
  expect(go).toHaveBeenLastCalledWith("findings/temporary-k2");
});

test("a file that was moved still warns, and says where it is now", async () => {
  saved = [{ ...STRIPE, state: "moved", moved_to: "/Users/dana/backup/kept.env" }];
  await openTab();
  expect((await screen.findByText("Moved")).closest("[data-slot=pill]")).toHaveAttribute("data-tone", "warning");
  expect(screen.getByText("to kept.env")).toHaveAttribute("title", "~/backup/kept.env");
});

test("a secret is dismissed and can be restored", async () => {
  await openTab();
  await press("Dismiss STRIPE_KEY in /tmp/tmp.x1");
  await waitFor(() => expect(screen.getByText("2 secrets saved in temporary files")).toBeInTheDocument());
  await press("Show dismissed");
  expect(screen.getByText("1 secret dismissed")).toBeInTheDocument();
  await press("Restore STRIPE_KEY in /tmp/tmp.x1");
  await waitFor(() => expect(screen.getByText("3 secrets saved in temporary files")).toBeInTheDocument());
  expect(screen.queryByRole("button", { name: "Show dismissed" })).toBeNull();
});

test("some or all are dismissed at once", async () => {
  await openTab();
  const box = await screen.findByRole("checkbox", { name: "Select GitHub token in /tmp/gh.json" });
  await userEvent.click(box);
  await userEvent.click(box);
  expect(screen.queryByRole("button", { name: "Dismiss" })).toBeNull();
  await userEvent.click(box);
  await press("Dismiss");
  await waitFor(() => expect(screen.getByText("2 secrets saved in temporary files")).toBeInTheDocument());
  await userEvent.click(screen.getByRole("checkbox", { name: "Select all" }));
  await userEvent.click(screen.getByRole("checkbox", { name: "Select all" }));
  await press("Dismiss all");
  expect(await screen.findByText("All dismissed")).toBeInTheDocument();
  expect(saved!.every((s) => s.dismissed)).toBe(true);
});

test("a long list has pages", async () => {
  saved = Array.from({ length: 30 }, (_, i) => ({ ...STRIPE, key: `k${i}`, path: `/tmp/${i}` }));
  await openTab();
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(26));
  await press(/next/i);
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(6));
});

test("it says why there is nothing, and when something failed", async () => {
  saved = null;
  await openTab();
  expect(await screen.findByText("This computer is not recorded")).toBeInTheDocument();
  await press("Go to Recordings");
  expect(go).toHaveBeenLastCalledWith("recordings");
  cleanup();
  forget();
  saved = [];
  await openTab();
  expect(await screen.findByText("No secrets in temporary files")).toBeInTheDocument();
  cleanup();
  forget();
  saved = [STRIPE];
  refuse = "plugin:recordings|temporary_dismiss";
  await openTab();
  await press("Dismiss all");
  expect(await screen.findByText("That did not work.")).toBeInTheDocument();
  expect(names()).toHaveLength(1);
});

test("its page tells all that was recorded of the file, and never the secret", async () => {
  findings = [FINDING];
  saved = [STRIPE, { ...STRIPE, key: "k4", name: "SMTP_PASSWORD", kind: "" }];
  render(<Item item="temporary-k1" go={go} />);
  expect(await screen.findByRole("heading", { name: "STRIPE_KEY" })).toBeInTheDocument();
  const text = await screen.findByLabelText("What was in the file");
  expect(text).toHaveTextContent("PORT=3000");
  expect(text).toHaveTextContent("the key, hidden");
  expect(text).not.toHaveTextContent("REDACTED");
  expect(screen.getByText("40 bytes")).toBeInTheDocument();
  expect(screen.getByText("Stripe live key")).toBeInTheDocument();
  expect(screen.getByText(/The file is deleted, so there is nothing to remove/)).toBeInTheDocument();
  const events = within(screen.getByRole("region", { name: "What happened to the file" })).getAllByRole("listitem");
  expect(events.map((e) => e.querySelector("p")!.textContent)).toEqual([
    "Created by cp",
    "Renamed to /tmp/tmp.x1 by mv",
    "Deleted",
  ]);
  expect(events[0]).toHaveTextContent("cp ~/code/shop/.env /tmp/a");

  await press("~/code/shop/.env");
  expect(go).toHaveBeenLastCalledWith("findings/41");
  await press("Fix the shop");
  expect(go).toHaveBeenLastCalledWith("recordings/one");
  await press("SMTP_PASSWORD");
  expect(go).toHaveBeenLastCalledWith("findings/temporary-k4");
  await press("Dismiss");
  await waitFor(() => expect(go).toHaveBeenLastCalledWith("findings"));
  expect(saved![0]!.dismissed).toBe(true);
});

test("a Hebrew title reads from right to left on its page, and a path with Hebrew folders does not", async () => {
  const file = "~/מסמכים/סודות/.env";
  saved = [{ ...STRIPE, title: "תיקון החנות", from: file }];
  findings = [{ ...FINDING, file }];
  render(<Item go={go} item="temporary-k1" />);
  expect(await screen.findByRole("button", { name: "תיקון החנות" })).toHaveAttribute("dir", "rtl");
  expect(await screen.findByRole("button", { name: file })).not.toHaveAttribute("dir");
});

test("the page of a file that is still there, was moved, or was dismissed", async () => {
  about = { size: 2048, text: null, events: [] };
  render(<Item item="temporary-k2" go={go} />);
  expect(await screen.findByText(/delete the file if nothing needs it/)).toBeInTheDocument();
  expect(await screen.findByText("What else was in the file was not recorded.")).toBeInTheDocument();
  expect(screen.getByText("2.0 KB")).toBeInTheDocument();
  expect(screen.queryByRole("region", { name: "What happened to the file" })).toBeNull();
  cleanup();

  saved = [{ ...STRIPE, state: "moved", moved_to: "/Users/dana/kept.env", dismissed: true }];
  about = { size: 3 * 1024 * 1024, text: null, events: [] };
  render(<Item item="temporary-k1" go={go} />);
  expect(await screen.findByText(/moved to ~\/kept.env/)).toBeInTheDocument();
  expect(await screen.findByText("3.0 MB")).toBeInTheDocument();
  await press("Restore");
  await waitFor(() => expect(screen.queryByText("Dismissed")).toBeNull());
  expect(go).not.toHaveBeenCalled();
});

test("a file that is still there can be opened from its page, and no other", async () => {
  render(<Item item="temporary-k2" go={go} />);
  await press("Open file");
  expect(opened).toEqual([{ key: "k2" }]);
  // It was deleted since the page was opened.
  refuse = "plugin:recordings|temporary_open";
  saved = [{ ...GITHUB, state: "deleted" }];
  await press("Open file");
  expect(await screen.findByText("That did not work.")).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole("button", { name: "Open file" })).toBeNull());
  expect(screen.getByRole("button", { name: "Dismiss" })).toBeInTheDocument();
});

test("a secret in a file that is still there can be opened and removed from the list", async () => {
  saved = [STRIPE, { ...GITHUB, name: "GH_TOKEN", from: "/Users/dana/.env" }];
  await openTab();
  const name = "GH_TOKEN in /tmp/gh.json";
  await press(`Open file ${name}`);
  expect(opened).toEqual([{ key: "k2" }]);
  // Of a file that is gone there is nothing to open.
  expect(screen.queryByRole("button", { name: "Open file STRIPE_KEY in /tmp/tmp.x1" })).toBeNull();

  const choose = async () => {
    await press(`Actions for ${name}`);
    await userEvent.click(await screen.findByRole("menuitem", { name: "Remove secret" }));
  };
  await choose();
  const dialog = await screen.findByRole("alertdialog", { name: "Remove GH_TOKEN from /tmp/gh.json?" });
  expect(dialog).toHaveTextContent("The one in ~/.env stays.");
  await press("Cancel");
  expect(screen.getByText("Still there")).toBeInTheDocument();
  refuse = "plugin:recordings|temporary_remove";
  await choose();
  await press("Remove secret");
  expect(await screen.findByText("That did not work.")).toBeInTheDocument();
  refuse = undefined;
  await choose();
  await press("Remove secret");
  expect(await screen.findByText("Removed")).toBeInTheDocument();
  expect(screen.queryByText("That did not work.")).toBeNull();
  expect(screen.queryByRole("button", { name: `Open file ${name}` })).toBeNull();
  // None of this opened the page of the row.
  expect(go).not.toHaveBeenCalled();
});

test("a secret is removed from its page, which then says so", async () => {
  render(<Item item="temporary-k2" go={go} />);
  await press("Remove secret");
  await userEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove secret" }));
  expect(await screen.findByText(/The secret is no longer in this file/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Remove secret" })).toBeNull();
});

test("the page says when nothing is known any more, and when reading or dismissing failed", async () => {
  render(<Item item="temporary-none" go={go} />);
  expect(await screen.findByText("This is no longer listed")).toBeInTheDocument();
  await press("All findings");
  expect(go).toHaveBeenLastCalledWith("findings");
  cleanup();
  refuse = "plugin:recordings|temporary_file";
  render(<Item item="temporary-k1" go={go} />);
  expect(await screen.findByText("That did not work.")).toBeInTheDocument();
  refuse = "plugin:recordings|temporary_dismiss";
  await press("Dismiss");
  await waitFor(() => expect(screen.getAllByText("That did not work.")).toHaveLength(2));
});

test("a secret without a name is called by its type or its file", () => {
  expect(secretOf({ ...OLD, from: "/Users/dana/id_ed25519" })).toBe("id_ed25519");
  const password = lookOfSecret({ ...OLD, name: "SMTP_PASSWORD" });
  expect(password).not.toBe(lookOfSecret(OLD));
});
