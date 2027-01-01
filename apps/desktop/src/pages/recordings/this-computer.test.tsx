// Agent Audit on this computer (this-computer.tsx), on Recordings and in the banner on top of the other pages.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp } from "../../app-mock";
import { Banner, Page } from ".";
import type { Here } from "./this-computer";

let features: string[];
/** The recorder on this computer; null when the build has none. */
let here: Here | null;
/** What the recorder is once it was set up, updated or started. */
let then: Here;
let hereFails: string;
/** What it answers when the computer is recorded and secret files are not blocked. */
let notBlocked: string | null;
/** Whether it goes on after the user quits the app. */
let afterQuit: { on: boolean; locked: boolean } | null;
/** The command calls the mock saw, newest last, so a test can assert what the page asked for. */
let calls: Array<{ command: string; args?: unknown }>;

beforeEach(() => {
  features = ["security_watch"];
  here = null;
  then = { state: "on", current: true, id: "rcc_1", sends: true, blocks: null };
  hereFails = "";
  notBlocked = null;
  afterQuit = null;
  calls = [];
  localStorage.clear();
  mockApp((command: string, args?: unknown) => {
    calls.push({ command, args });
    if (command === "plugin:recordings|recordings_list") return { token: "1", order: [], rows: {} };
    if (command === "plugin:recordings|recorder_here") return here;
    if (command === "plugin:recordings|recorder_after_quit") return afterQuit;
    if (command.startsWith("plugin:recordings|recorder_here_")) {
      if (hereFails) throw { kind: "denied", message: hereFails };
      if (/_(on|update)$/.test(command)) here = then;
      if (command.endsWith("_off")) here = { state: "off", current: false, id: null, sends: null, blocks: null };
      if (command.endsWith("_block") && here) {
        const { on, env } = args as { on: boolean; env: boolean };
        here = { ...here, blocks: { state: on ? "on" : "off", problem: null, env: on ? env : null } };
      }
      return command.endsWith("_on") ? notBlocked : null;
    }
    if (command === "plugin:settings|computer_name") return "Dana's MacBook Pro";
    if (command === "api") {
      const { path } = args as { path: string };
      if (path.startsWith("/v1/entitlements")) return { status: 200, body: JSON.stringify({ features }) };
      return { status: 204, body: "" };
    }
    return undefined;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

const OFF: Here = { state: "off", current: false, id: null, sends: null, blocks: null };
const asked = (name: string) => calls.find((c) => c.command === `plugin:recordings|recorder_here_${name}`);

test("a build without the recorder says nothing about this computer", async () => {
  render(<Page go={() => {}} />);
  await screen.findByText("No recordings yet");
  expect(screen.queryByText(/This computer is recorded/)).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /this computer/ })).not.toBeInTheDocument();
});

test("one button sets it up under the computer's own name", async () => {
  here = OFF;
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Allow" }));
  expect(await screen.findByText("This computer is recorded.")).toBeInTheDocument();
  expect(asked("on")?.args).toEqual({ name: "Dana's MacBook Pro", block: false });
});

test("on Free it is set up for this computer only, and nothing is made at the server", async () => {
  features = [];
  here = OFF;
  then = { state: "on", current: true, id: null, sends: false, blocks: null };
  render(<Page go={() => {}} />);
  expect(
    await screen.findByText(/administrator's password once. Recordings stay on this computer\.$/),
  ).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Allow" }));
  expect(await screen.findByText("This computer is recorded. Recordings stay on this computer.")).toBeInTheDocument();
  expect(asked("on")?.args).toEqual({ block: false });
});

test("after an upgrade it is connected with one button", async () => {
  here = { state: "on", current: true, id: null, sends: false, blocks: null };
  render(<Page go={() => {}} />);
  expect(await screen.findByText(/the recordings stay on it/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByText("This computer is recorded.")).toBeInTheDocument();
  expect(asked("on")?.args).toEqual({ name: "Dana's MacBook Pro", block: false });
});

test("someone who declines the password sees that nothing changed and can set it up later", async () => {
  here = OFF;
  hereFails = "You did not confirm, so nothing was changed.";
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Allow" }));
  expect(await screen.findByText(hereFails)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Allow" })).toBeEnabled();
});

test("without Full Disk Access it opens the setting, and is on once the user comes back", async () => {
  here = { state: "needs_access", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<Page go={() => {}} />);
  const button = await screen.findByRole("button", { name: "Open System Settings" });
  vi.useFakeTimers();
  try {
    fireEvent.click(button);
    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(asked("allow")).toBeDefined();
    // macOS starts the recorder a few seconds after the user is back.
    fireEvent.focus(window);
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    here = then;
    expect(screen.getByText("Agent Audit needs Full Disk Access")).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(screen.getByText("This computer is recorded.")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test.each([
  ["Start again", { state: "not_running", current: true, id: null, sends: null, blocks: null }],
  ["Allow", { state: "on", current: false, id: null, sends: true, blocks: null }],
] as const)("%s puts the app's own recorder in place", async (name, now) => {
  here = now;
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name }));
  await waitFor(() => expect(screen.queryByRole("button", { name })).not.toBeInTheDocument());
  expect(asked("update")).toBeDefined();
});

test("one that was set up elsewhere is not said to be in this workspace", async () => {
  here = { state: "on", current: true, id: null, sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await screen.findByText(/set up from another workspace or by an administrator/)).toBeInTheDocument();
});

test("turning it off asks first and also stops the computer", async () => {
  here = then;
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Actions for this computer" }));
  await user.click(await screen.findByRole("menuitem", { name: "Turn off" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Turn off" }));
  expect(await screen.findByRole("button", { name: "Allow" })).toBeInTheDocument();
  expect(asked("off")?.args).toEqual({ id: "rcc_1" });
});

test("a failed turn off says why", async () => {
  here = then;
  hereFails = "You did not confirm, so nothing was changed.";
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Actions for this computer" }));
  await user.click(await screen.findByRole("menuitem", { name: "Turn off" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Turn off" }));
  expect(await screen.findByText(hereFails)).toBeInTheDocument();
});

/** Waits until the banner has everything it asked for. */
const settled = async (reads: number) => {
  await waitFor(() => expect(calls.length).toBeGreaterThanOrEqual(reads));
  await act(() => new Promise((r) => setTimeout(r)));
};

test.each([
  ["it is on", () => (here = then)],
  ["the build has no recorder", () => (here = null)],
])("the banner is silent when %s", async (_, set) => {
  here = OFF;
  set();
  const { container } = render(<Banner page="home" />);
  await settled(3);
  expect(container).toBeEmptyDOMElement();
});

test("the banner allows it from any page, and says why when that fails", async () => {
  here = OFF;
  hereFails = "You did not confirm, so nothing was changed.";
  const user = userEvent.setup();
  const { container } = render(<Banner page="home" />);
  await user.click(await screen.findByRole("button", { name: "Allow" }));
  expect(await screen.findByText(hereFails)).toBeInTheDocument();
  hereFails = "";
  await user.click(screen.getByRole("button", { name: "Allow" }));
  await waitFor(() => expect(container).toBeEmptyDOMElement());
  expect(asked("on")).toBeDefined();
});

test("a closed banner stays closed on every page and after a restart, until something else is needed", async () => {
  here = OFF;
  const user = userEvent.setup();
  const first = render(<Banner page="home" />);
  await user.click(await screen.findByRole("button", { name: "Close" }));
  expect(first.container).toBeEmptyDOMElement();
  first.unmount();

  calls = [];
  const next = render(<Banner page="sessions" />);
  await settled(3);
  expect(next.container).toBeEmptyDOMElement();

  here = { state: "not_running", current: true, id: "rcc_1", sends: true, blocks: null };
  next.rerender(<Banner page="home" />);
  expect(await screen.findByText("Agent Audit stopped recording this computer.")).toBeInTheDocument();
});

test("once it has recorded, a closed banner can come back", async () => {
  here = { state: "not_running", current: true, id: "rcc_1", sends: true, blocks: null };
  const user = userEvent.setup();
  const view = render(<Banner page="home" />);
  await user.click(await screen.findByRole("button", { name: "Close" }));
  here = then;
  view.rerender(<Banner page="agents" />);
  await waitFor(() => expect(localStorage.getItem("agent-audit-banner-closed")).toBeNull());
  here = { state: "not_running", current: true, id: "rcc_1", sends: true, blocks: null };
  view.rerender(<Banner page="home" />);
  expect(await screen.findByText("Agent Audit stopped recording this computer.")).toBeInTheDocument();
});

test("a new version of the app asks to update the recorder, on every page until it is closed", async () => {
  here = { ...then, current: false };
  const user = userEvent.setup();
  const view = render(<Banner page="home" />);
  expect(await screen.findByText("Agent Audit needs your permission to update.")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Close" }));
  expect(view.container).toBeEmptyDOMElement();
  // The version after it is news again.
  here = then;
  view.rerender(<Banner page="agents" />);
  await waitFor(() => expect(localStorage.getItem("agent-audit-banner-closed")).toBeNull());
  here = { ...then, current: false };
  view.rerender(<Banner page="home" />);
  await user.click(await screen.findByRole("button", { name: "Allow" }));
  await waitFor(() => expect(view.container).toBeEmptyDOMElement());
  expect(asked("update")).toBeDefined();
});

test("a recorder that updates itself is not asked about, unless it did not work", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  here = { ...then, current: false, renewing: true };
  const view = render(<Banner page="home" />);
  await settled(1);
  expect(view.container).toBeEmptyDOMElement();
  // It had its time, and the old one is still there.
  here = { ...then, current: false, renewing: false };
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(await screen.findByText("Agent Audit needs your permission to update.")).toBeInTheDocument();
  vi.useRealTimers();
});

test("Full Disk Access is asked for after the update, not before and after", async () => {
  here = { ...then, state: "needs_access", current: false };
  then = { ...then, state: "needs_access" };
  const user = userEvent.setup();
  render(<Banner page="home" />);
  await user.click(await screen.findByRole("button", { name: "Allow" }));
  expect(await screen.findByRole("button", { name: "Open System Settings" })).toBeInTheDocument();
  expect(asked("update")).toBeDefined();
});

test("a recorder of an administrator is not asked about on every page", async () => {
  here = { ...then, id: null, current: false };
  const { container } = render(<Banner page="home" />);
  await settled(3);
  expect(container).toBeEmptyDOMElement();
});

test("Recordings says it itself, also after the banner was closed", async () => {
  here = OFF;
  localStorage.setItem("agent-audit-banner-closed", "off");
  const { container } = render(<Banner page="recordings" />);
  expect(container).toBeEmptyDOMElement();
  render(<Page go={() => {}} />);
  expect(await screen.findByText("Allow Agent Audit to record this computer")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Close" })).not.toBeInTheDocument();
});

test("the page of one recording has the banner, as that page does not say it", async () => {
  here = OFF;
  render(<Banner page="recordings" item="rcd_1" />);
  expect(await screen.findByRole("button", { name: "Allow" })).toBeInTheDocument();
});

test("one that waits for the user can be turned off as well", async () => {
  here = { state: "needs_access", current: true, id: "rcc_1", sends: true, blocks: null };
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Turn off" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Turn off" }));
  expect(await screen.findByRole("button", { name: "Allow" })).toBeInTheDocument();
  expect(asked("off")?.args).toEqual({ id: "rcc_1" });
});

const OPEN = { state: "off", problem: null, env: null } as const;
const BLOCKED = { state: "on", problem: null, env: false } as const;

test("one password records the computer and blocks secret files", async () => {
  here = { ...OFF, blocks: OPEN };
  then = { ...then, blocks: BLOCKED };
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("checkbox", { name: /block agents from reading SSH keys/ })).toBeChecked();
  await userEvent.click(screen.getByRole("button", { name: "Allow" }));
  expect(await screen.findByText("Agents cannot read SSH keys or sign-in files.")).toBeInTheDocument();
  expect(asked("on")?.args).toMatchObject({ block: true });
});

test("someone can have it recorded only, also from the banner, which says nothing of secret files", async () => {
  here = { ...OFF, blocks: OPEN };
  then = { ...then, blocks: OPEN };
  const page = render(<Page go={() => {}} />);
  await userEvent.click(await screen.findByRole("checkbox"));
  await userEvent.click(screen.getByRole("button", { name: "Allow" }));
  expect(await screen.findByText("Agents can read SSH keys and sign-in files.")).toBeInTheDocument();
  expect(asked("on")?.args).toMatchObject({ block: false });
  page.unmount();

  calls = [];
  here = { ...OFF, blocks: OPEN };
  render(<Banner page="home" />);
  await userEvent.click(await screen.findByRole("button", { name: "Allow" }));
  await waitFor(() => expect(asked("on")?.args).toMatchObject({ block: false }));
});

test("a computer that is recorded but cannot block says why", async () => {
  here = { ...OFF, blocks: OPEN };
  then = { ...then, blocks: OPEN };
  notBlocked = "Secret files are not blocked: this system cannot refuse files.";
  render(<Page go={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Allow" }));
  expect(await screen.findByText(notBlocked)).toBeInTheDocument();
  expect(screen.getByText("This computer is recorded.")).toBeInTheDocument();
});

test("blocking is turned on, reaches .env files and is stopped, on Free as well", async () => {
  features = [];
  here = { ...then, id: null, sends: false, blocks: OPEN };
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Block" }));
  expect(await screen.findByText("Agents cannot read SSH keys or sign-in files.")).toBeInTheDocument();
  expect(asked("block")?.args).toEqual({ on: true, env: false });

  await user.click(screen.getByRole("button", { name: "Actions for secret files" }));
  await user.click(await screen.findByRole("menuitem", { name: "Block .env files" }));
  expect(await screen.findByText("Agents cannot read SSH keys, sign-in files or .env files.")).toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Actions for secret files" }));
  await user.click(await screen.findByRole("menuitem", { name: "Stop blocking" }));
  expect(await screen.findByText("Agents can read SSH keys and sign-in files.")).toBeInTheDocument();
  expect(calls.filter((c) => c.command.endsWith("_block")).map((c) => c.args)).toEqual([
    { on: true, env: false },
    { on: true, env: true },
    { on: false, env: false },
  ]);
});

test.each([
  [{ state: "failed", problem: "no disk", env: true }, "Secret files are not blocked: no disk."],
  [{ state: "not_running", problem: null, env: true }, "Secret files are not blocked: blocking stopped."],
] as const)("a guard that does not block is never said to, and can be tried again", async (blocks, text) => {
  here = { ...then, blocks };
  render(<Page go={() => {}} />);
  expect(await screen.findByText(text)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  // With what was blocked before.
  await waitFor(() => expect(asked("block")?.args).toEqual({ on: true, env: true }));
});

test("a recorder from before is updated first", async () => {
  here = { ...then, current: false, blocks: OPEN };
  render(<Page go={() => {}} />);
  await screen.findByText("Allow Agent Audit to update");
  expect(screen.queryByRole("group", { name: "Secret files" })).not.toBeInTheDocument();
});

test("turning Agent Audit off says that it ends the blocking", async () => {
  here = { ...then, blocks: BLOCKED };
  const user = userEvent.setup();
  render(<Page go={() => {}} />);
  await user.click(await screen.findByRole("button", { name: "Actions for this computer" }));
  await user.click(await screen.findByRole("menuitem", { name: "Turn off" }));
  expect(await screen.findByRole("alertdialog")).toHaveTextContent("Agents can read secret files again.");
});

test("says so when recording ends with the app", async () => {
  features = [];
  here = { state: "on", current: true, id: null, sends: false, blocks: null };
  afterQuit = { on: false, locked: false };
  render(<Page go={() => {}} />);
  expect(await screen.findByText(/This computer is recorded while Locksmith is open\./)).toBeInTheDocument();
});

test("the banner tells the app whether the plan keeps recordings", async () => {
  render(<Banner page="home" />);
  await waitFor(() =>
    expect(calls).toContainEqual({ command: "plugin:recordings|recorder_after_quit", args: { always: true } }),
  );
});
