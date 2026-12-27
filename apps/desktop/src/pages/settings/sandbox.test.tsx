import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, expect, test } from "vitest";
import { Page } from ".";

afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

type InAgent = { id: string; name: string; state: string; problem: string | null };

/** The Settings page on a computer with these agents; `here` can be changed while it is open. */
function computer(agents: InAgent[], { on = false, broken = "" } = {}) {
  const here = { on, env: false, agents };
  mockIPC(
    (command, args) => {
      if (command === "plugin:settings|starts_at_login") return true;
      if (command === "plugin:sandbox|sandbox") return { ...here };
      if (command === "plugin:sandbox|set_sandbox") {
        if (broken) throw { kind: "unavailable", message: broken };
        return Object.assign(here, args);
      }
      return { status: 503, body: "{}" };
    },
    { shouldMockEvents: true },
  );
  render(<Page />);
  return here;
}

const claude = (state: string, problem: string | null = null) => ({
  id: "claude-code",
  name: "Claude Code",
  state,
  problem,
});
const codex = (state: string) => ({ id: "codex", name: "Codex", state, problem: null });

test("the sandbox is off until the user turns it on, and .env files are a second choice", async () => {
  const here = computer([claude("on"), codex("on")]);
  const all = await screen.findByRole("switch", { name: "Agent sandbox", checked: false });
  expect(screen.getByText(/Commands run by Claude Code and Codex cannot read/)).toBeVisible();
  expect(screen.queryByRole("switch", { name: /\.env/ })).toBeNull();
  await userEvent.click(all);
  await userEvent.click(await screen.findByRole("switch", { name: /\.env/, checked: false }));
  expect(await screen.findByRole("switch", { name: /\.env/, checked: true })).toBeVisible();
  expect(here).toMatchObject({ on: true, env: true });
  await userEvent.click(screen.getByRole("switch", { name: "Agent sandbox" }));
  expect(await screen.findByRole("switch", { name: "Agent sandbox", checked: false })).toBeVisible();
  // The second choice is still there when the first comes back.
  expect(here).toMatchObject({ on: false, env: true });
});

test("names the agent that has no sandbox of ours, and why", async () => {
  const here = computer([claude("off_by_user"), codex("own_settings")], { on: true });
  expect(await screen.findByText(/^Claude Code: its sandbox is switched off/)).toBeVisible();
  expect(screen.getByText(/^Codex: it has sandbox settings of your own/)).toBeVisible();
  // It claims nothing for an agent that does not have it.
  expect(screen.queryByText(/cannot read SSH keys/)).toBeNull();
  here.agents = [claude("on"), codex("own_settings")];
  await act(() => emit("sandbox"));
  expect(await screen.findByText(/^Commands run by Claude Code cannot/)).toBeVisible();
  // Changed by Rust while the page is open.
  here.agents = [claude("failed", "~/.claude/settings.json: is not valid JSON"), codex("no_tools")];
  await act(() => emit("sandbox"));
  expect(await screen.findByText(/settings\.json: is not valid JSON/)).toBeVisible();
  expect(screen.getByText(/^Codex: install bubblewrap and socat/)).toBeVisible();
});

test("a computer without such an agent has no switch, and a choice that fails says why", async () => {
  computer([]);
  await screen.findByRole("switch", { name: "Open at login", checked: true });
  expect(screen.queryByRole("switch", { name: "Agent sandbox" })).toBeNull();
  cleanup();
  computer([claude("off")], { broken: "Locksmith could not save that choice." });
  const all = await screen.findByRole("switch", { name: "Agent sandbox" });
  await userEvent.click(all);
  expect(await screen.findByText("Locksmith could not save that choice.")).toBeVisible();
  expect(all).not.toBeChecked();
});
