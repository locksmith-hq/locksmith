import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, expect, test, vi } from "vitest";
import { Page } from ".";

const NO_SANDBOX = { on: false, env: false, agents: [] };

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
      if (command === "plugin:sandbox|sandbox") return NO_SANDBOX;
      if (command === "plugin:settings|starts_at_login") return on;
      if (command === "plugin:settings|set_starts_at_login") {
        if (broken) throw { kind: "unavailable", message: "The system did not let Locksmith change its login item." };
        return (on = (args as { on: boolean }).on);
      }
      return { status: 503, body: "{}" };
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
      if (command === "plugin:sandbox|sandbox") return NO_SANDBOX;
      if (command === "plugin:settings|starts_at_login")
        throw { kind: "unavailable", message: "The system did not let Locksmith change its login item." };
      return { status: 503, body: "{}" };
    },
    { shouldMockEvents: true },
  );
  render(<Page />);
  expect(await screen.findByText(/did not let Locksmith/)).toBeVisible();
  expect(screen.getByRole("switch", { name: "Open at login" })).toBeDisabled();
});

const FREE = {
  plan: { id: "free", name: "Free", rank: 0 },
  source: "default",
  seats: null,
  ends_at: null as string | null,
  limits: { users: 3, projects: 1, agents: null },
  usage: { users: 2, projects: 1, agents: 4 },
};

/** The page of a user with `role` in the open workspace; answers how often the bill was opened. */
function planned(plan: object | null, { role = "owner", billed = true, unknown = false, broken = false } = {}) {
  const opened = vi.fn();
  const body = (path: string) => {
    if (path === "/v1/entitlements") return plan;
    // An owner of another workspace only is not one here.
    if (path.startsWith("/v1/orgs"))
      return {
        items: [
          { id: "org_2", role: "owner" },
          { id: "org_1", role },
        ],
      };
    return {};
  };
  mockIPC(
    (command, args) => {
      if (command === "plugin:sandbox|sandbox") return NO_SANDBOX;
      if (command === "session") return { signed_in: true, server: "https://ls.example", workspace: "org_1" };
      if (command === "plugin:settings|starts_at_login") return true;
      if (command === "plugin:settings|has_billing") {
        if (unknown) throw { kind: "unavailable", message: "Could not reach Locksmith at https://ls.example." };
        return billed;
      }
      if (command === "plugin:settings|open_billing") {
        opened(args);
        if (broken) throw { kind: "unavailable", message: "Could not open the browser." };
        return null;
      }
      const found = body((args as { path: string }).path);
      return found
        ? { status: 200, body: JSON.stringify(found) }
        : { status: 503, body: JSON.stringify({ title: "Locksmith is busy", status: 503 }) };
    },
    { shouldMockEvents: true },
  );
  render(<Page />);
  return opened;
}

test("an owner sees the plan with what is used of its limits, and upgrades in the browser", async () => {
  const opened = planned(FREE);
  expect(await screen.findByText("Free plan")).toBeVisible();
  expect(screen.getByText("2 of 3 users, 1 of 1 project")).toBeVisible();
  await userEvent.click(await screen.findByRole("button", { name: "Upgrade" }));
  // Straight to the plans to choose from.
  expect(opened).toHaveBeenCalledExactlyOnceWith({ plans: true });
});

test("a paid plan is managed, not upgraded, and shows the limit the server enforces and its end", async () => {
  const opened = planned({
    ...FREE,
    plan: { id: "team", name: "Team", rank: 1 },
    source: "trial",
    // The plan allows fewer users than the seats bought.
    seats: 15,
    ends_at: "2027-01-15T12:00:00Z",
    limits: { users: 10, projects: null, agents: null },
  });
  expect(await screen.findByText("Team plan")).toBeVisible();
  expect(screen.getByText(/^Trial until .*2027.*\. 2 of 10 users$/)).toBeVisible();
  await userEvent.click(await screen.findByRole("button", { name: "Manage plan" }));
  expect(opened).toHaveBeenCalledExactlyOnceWith({ plans: false });
  expect(screen.queryByRole("button", { name: "Upgrade" })).toBeNull();
});

test.each([
  ["a member", { role: "member" }],
  ["a self-hosted server", { billed: false }],
])("%s gets the plan without a button", async (_, who) => {
  planned(FREE, who);
  expect(await screen.findByText("Free plan")).toBeVisible();
  // Whatever would bring the button has been answered.
  await new Promise((r) => setTimeout(r, 50));
  expect(screen.queryByRole("button", { name: "Upgrade" })).toBeNull();
});

test("says why when the plan can't be read or the browser does not open", async () => {
  planned(null);
  expect(await screen.findByText("Plan")).toBeVisible();
  expect(screen.getByText(/Locksmith is busy/)).toBeVisible();
  cleanup();
  // An owner without the button is told what is missing.
  planned(FREE, { unknown: true });
  expect(await screen.findByText(/1 of 1 project\. Could not reach Locksmith/)).toBeVisible();
  cleanup();
  planned(FREE, { broken: true });
  await userEvent.click(await screen.findByRole("button", { name: "Upgrade" }));
  expect(await screen.findByText("Could not open the browser.")).toBeVisible();
});
