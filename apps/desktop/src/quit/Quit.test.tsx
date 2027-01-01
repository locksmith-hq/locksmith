import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { mockApp } from "../app-mock";
import { Quit } from "./Quit";

let locked: boolean;
let calls: string[];

beforeEach(() => {
  locked = false;
  calls = [];
  mockApp((command) => {
    if (command === "plugin:recordings|recorder_after_quit") return { on: true, locked };
    calls.push(command);
    return null;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

test.each([
  ["Quit Locksmith", "leave"],
  ["Open Settings", "open_settings"],
  ["Close", "stay"],
])("%s", async (name, command) => {
  render(<Quit />);
  expect(screen.getByRole("dialog", { name: "Recording continues after you quit" })).toBeVisible();
  expect(await screen.findByText(/You can change this in Settings\./)).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name }));
  await waitFor(() => expect(calls).toEqual([`plugin:quit|${command}`]));
});

test("Escape keeps the app open", async () => {
  render(<Quit />);
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(calls).toEqual(["plugin:quit|stay"]));
});

test("does not send the user to a setting that the workspace keeps", async () => {
  locked = true;
  render(<Quit />);
  expect(await screen.findByText(/Your workspace keeps this on\./)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Open Settings" })).not.toBeInTheDocument();
});
