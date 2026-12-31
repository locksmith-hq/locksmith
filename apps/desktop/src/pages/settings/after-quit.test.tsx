// Keep recording after you quit (../recordings/after-quit.tsx).
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { mockApp } from "../../app-mock";
import type { AfterQuit } from "../recordings/after-quit";
import { Page } from ".";

const NAME = "Keep recording after you quit";
const PLAN = {
  plan: { id: "free", name: "Free", rank: 0 },
  source: "default",
  seats: null,
  ends_at: null,
  limits: { users: 3, projects: 1, agents: null },
  usage: { users: 2, projects: 1, agents: 4 },
};
let features: string[];
let state: AfterQuit | null;
let fails: string;
let asked: unknown[];
let sets: unknown[];

beforeEach(() => {
  features = [];
  state = { on: true, locked: false };
  fails = "";
  asked = [];
  sets = [];
  localStorage.clear();
  mockApp((command, args) => {
    if (command === "plugin:sandbox|sandbox") return { on: false, env: false, agents: [] };
    if (command === "plugin:settings|starts_at_login") return true;
    if (command === "plugin:recordings|recorder_after_quit") {
      const { always } = args as { always?: boolean };
      asked.push(always);
      return state && (always ? { on: true, locked: true } : state);
    }
    if (command === "plugin:recordings|recorder_after_quit_set") {
      sets.push(args);
      if (fails) throw { kind: "denied", message: fails };
      state = { on: (args as { on: boolean }).on, locked: false };
      return null;
    }
    if (command === "api" && (args as { path: string }).path.startsWith("/v1/entitlements"))
      return { status: 200, body: JSON.stringify({ ...PLAN, features }) };
    return { status: 503, body: "{}" };
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

test("turning it off is asked first, and turning it on is not", async () => {
  render(<Page />);
  await userEvent.click(await screen.findByRole("switch", { name: NAME, checked: true }));
  expect(screen.getByText(/What agents start doing while Locksmith is closed is not recorded/)).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(sets).toEqual([]);
  await userEvent.click(screen.getByRole("switch", { name: NAME }));
  await userEvent.click(screen.getByRole("button", { name: "Stop when I quit" }));
  expect(await screen.findByText(/Agents already at work are recorded until they finish/)).toBeVisible();
  await userEvent.click(await screen.findByRole("switch", { name: NAME, checked: false }));
  expect(await screen.findByRole("switch", { name: NAME, checked: true })).toBeVisible();
  expect(sets).toEqual([{ on: false }, { on: true }]);
});

test("says why when it did not change", async () => {
  fails = "The administrator's password was not given.";
  render(<Page />);
  await userEvent.click(await screen.findByRole("switch", { name: NAME }));
  await userEvent.click(screen.getByRole("button", { name: "Stop when I quit" }));
  expect(await screen.findByText(fails)).toBeVisible();
  expect(screen.getByRole("switch", { name: NAME })).toBeChecked();
});

test("a workspace whose plan keeps recordings keeps it on", async () => {
  features = ["security_watch"];
  render(<Page />);
  expect(await screen.findByText(/Your workspace keeps this on\./)).toBeVisible();
  expect(screen.getByRole("switch", { name: NAME })).toBeDisabled();
  expect(asked).toContain(true);
});

test("is not there when nothing records on this computer", async () => {
  state = null;
  render(<Page />);
  await screen.findByRole("switch", { name: "Open at login" });
  await waitFor(() => expect(asked).toContain(false));
  expect(screen.queryByRole("switch", { name: NAME })).not.toBeInTheDocument();
});
