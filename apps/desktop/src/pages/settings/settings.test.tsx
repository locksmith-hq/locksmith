import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, expect, test } from "vitest";
import { Page } from ".";

afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

test("Open at login shows the system's state, changes it, and says why when it cannot", async () => {
  let on = true;
  let broken = false;
  mockIPC(
    (command, args) => {
      if (command === "plugin:settings|starts_at_login") return on;
      if (command === "plugin:settings|set_starts_at_login") {
        if (broken) throw { kind: "unavailable", message: "The system did not let Locksmith change its login item." };
        return (on = (args as { on: boolean }).on);
      }
      return { status: 200, body: "{}" };
    },
    { shouldMockEvents: true },
  );
  render(<Page />);
  const login = await screen.findByRole("switch", { name: "Open at login", checked: true });
  await userEvent.click(login);
  expect(await screen.findByRole("switch", { name: "Open at login", checked: false })).toBeVisible();
  expect(on).toBe(false);
  broken = true;
  await userEvent.click(login);
  expect(await screen.findByText(/did not let Locksmith/)).toBeVisible();
  expect(login).not.toBeChecked();
});

test("says why when the system does not tell whether the app opens at login", async () => {
  mockIPC(
    (command) => {
      if (command === "plugin:settings|starts_at_login")
        throw { kind: "unavailable", message: "The system did not let Locksmith change its login item." };
      return { status: 200, body: "{}" };
    },
    { shouldMockEvents: true },
  );
  render(<Page />);
  expect(await screen.findByText(/did not let Locksmith/)).toBeVisible();
  expect(screen.getByRole("switch", { name: "Open at login" })).toBeDisabled();
});
