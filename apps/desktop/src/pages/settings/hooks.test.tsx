import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, expect, test } from "vitest";
import { mockApp } from "../../app-mock";
import { Page } from ".";

afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

test("agent hooks are off until the user turns them on, and go again", async () => {
  let on = false;
  let left = "";
  mockApp((command, args) => {
    if (command === "plugin:settings|starts_at_login") return true;
    if (command === "plugin:agents|hooks") return { on, kept_by: null };
    if (command === "plugin:agents|set_hooks") {
      on = (args as { on: boolean }).on;
      if (left) throw { kind: "unavailable", message: left };
      return null;
    }
    if (command === "plugin:sandbox|sandbox") return { on: false, env: false, agents: [] };
    return { status: 503, body: "{}" };
  });
  render(<Page />);
  const hooks = await screen.findByRole("switch", { name: "Agent hooks", checked: false });
  await waitFor(() => expect(hooks).toBeEnabled());
  await userEvent.click(hooks);
  await waitFor(() => expect(hooks).toBeChecked());
  expect(screen.getByText(/Turning this off takes them out/)).toBeVisible();
  // One file could not be changed: it says which, and the switch is off all the same.
  left = "Locksmith could not take its hook out of ~/.claude/settings.json: it is not valid JSON.";
  await userEvent.click(hooks);
  expect(await screen.findByText(left)).toBeVisible();
  await waitFor(() => expect(hooks).not.toBeChecked());
});

test("agent hooks a workspace keeps on cannot be turned off", async () => {
  mockApp((command) => {
    if (command === "plugin:settings|starts_at_login") return true;
    if (command === "plugin:agents|hooks") return { on: true, kept_by: "Acme" };
    if (command === "plugin:sandbox|sandbox") return { on: false, env: false, agents: [] };
    return { status: 503, body: "{}" };
  });
  render(<Page />);
  expect(await screen.findByText(/^Acme keeps this on\./)).toBeVisible();
  const hooks = screen.getByRole("switch", { name: "Agent hooks", checked: true });
  expect(hooks).toBeDisabled();
  expect(screen.queryByText(/Turning this off/)).toBeNull();
});
