import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { App } from "./App";
import { api, type Session } from "./lib/bridge";
import { useRead } from "./lib/read";
import { PAGES } from "./shell/pages";

const OUT: Session = { signed_in: false, server: null, workspace: null };
const IN: Session = { signed_in: true, server: "https://locksmith.example.com", workspace: "org_a" };
const ACME = { id: "org_a", name: "Acme" };
const SIDE = { id: "org_b", name: "Side projects" };

let session: Session;
let orgs: { status: number; body: unknown };
/** A command that answers with an error, by name. */
let refuse: Record<string, string>;
let calls: [string, unknown][];

beforeEach(() => {
  session = IN;
  orgs = { status: 200, body: { items: [ACME, SIDE] } };
  refuse = {};
  calls = [];
  mockIPC(
    (command, args) => {
      calls.push([command, args]);
      if (refuse[command]) throw { kind: "unavailable", message: refuse[command] };
      const a = args as Record<string, string>;
      if (command === "sign_in") session = { signed_in: true, server: a.server!, workspace: null };
      if (command === "sign_out") {
        session = OUT;
        void emit("signed-out");
      }
      if (command === "choose_workspace") session = { ...session, workspace: a.id! };
      if (command === "plugin:findings|found") return { at: 0, files: 0, left_out: [], findings: [] };
      if (command === "api" && a.path!.startsWith("/v1/orgs"))
        return { status: orgs.status, body: JSON.stringify(orgs.body) };
      if (command === "api") return { status: 200, body: JSON.stringify({ items: [], email: "dana@acme.example" }) };
      if (command.startsWith("plugin:")) return null;
      return session;
    },
    { shouldMockEvents: true },
  );
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const tell = (event: string, payload?: unknown) => act(() => emit(event, payload));

test("signs in with only the server's address, and opens the first workspace by itself", async () => {
  session = OUT;
  render(<App />);
  const go = await screen.findByRole("button", { name: "Continue in browser" });
  expect(go).toBeDisabled();
  await userEvent.type(screen.getByLabelText(/Server address/), "locksmith.example.com");
  await userEvent.click(go);
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  expect(calls).toContainEqual(["sign_in", { server: "locksmith.example.com" }]);
  expect(calls).toContainEqual(["choose_workspace", { id: "org_a" }]);
});

test("says why a sign-in failed and lets the user try again", async () => {
  session = OUT;
  refuse.sign_in = "Sign-in was cancelled in the browser.";
  render(<App />);
  await userEvent.type(await screen.findByLabelText(/Server address/), "x.example{Enter}");
  expect(await screen.findByText("Sign-in was cancelled in the browser.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Continue in browser" })).toBeEnabled();
});

test("a sign-in that cannot be read is an error with a way to try again", async () => {
  refuse.session = "The keychain is locked.";
  render(<App />);
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
});

test("a user with no workspace is told what to do, and a failed read says why", async () => {
  session = { ...IN, workspace: null };
  orgs = { status: 503, body: { title: "Locksmith is starting" } };
  render(<App />);
  expect(await screen.findByText("Locksmith is starting")).toBeVisible();
  orgs = { status: 200, body: { items: [] } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("No workspace")).toBeVisible();
});

test("every page opens from the sidebar under its own name", async () => {
  render(<App />);
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(
    within(nav)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Home", "Approvals", "Sessions", "Agents", "Secrets", "Findings"]);
  for (const { name } of PAGES) {
    await userEvent.click(screen.getByRole("button", { name }));
    expect(screen.getByRole("heading", { level: 1, name })).toBeVisible();
    expect(screen.getByRole("button", { name })).toHaveAttribute("aria-current", "page");
  }
});

test("the menu bar opens a page, and one that does not exist changes nothing", async () => {
  render(<App />);
  await screen.findByRole("heading", { level: 1, name: "Home" });
  await tell("open-page", "approvals");
  expect(screen.getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
  await tell("open-page", "nowhere");
  expect(screen.getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
});

test("says when the server cannot be reached, until it can", async () => {
  render(<App />);
  await screen.findByRole("heading", { level: 1, name: "Home" });
  await tell("offline");
  expect(screen.getByText(/cannot be reached/)).toBeVisible();
  await tell("live", []);
  expect(screen.queryByText(/cannot be reached/)).toBeNull();
});

test("changes the workspace in the sidebar", async () => {
  render(<App />);
  await userEvent.click(await screen.findByRole("combobox", { name: "Workspace" }));
  await userEvent.click(await screen.findByRole("option", { name: "Side projects" }));
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Workspace" })).toHaveTextContent("Side projects"));
  expect(calls).toContainEqual(["choose_workspace", { id: "org_b" }]);
});

test("a failed switch says why and keeps the workspace", async () => {
  refuse.choose_workspace = "The keychain is locked.";
  render(<App />);
  await userEvent.click(await screen.findByRole("combobox", { name: "Workspace" }));
  await userEvent.click(await screen.findByRole("option", { name: "Side projects" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The keychain is locked.");
  expect(screen.getByRole("combobox", { name: "Workspace" })).toHaveTextContent("Acme");
});

test("a workspace the user is no longer in gives way to one they have", async () => {
  session = { ...IN, workspace: "org_gone" };
  render(<App />);
  await waitFor(() => expect(calls).toContainEqual(["choose_workspace", { id: "org_a" }]));
  expect(await screen.findByRole("combobox", { name: "Workspace" })).toHaveTextContent("Acme");
});

test("a first workspace that could not be saved is tried again", async () => {
  session = { ...IN, workspace: null };
  refuse.choose_workspace = "The keychain is locked.";
  render(<App />);
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
});

test("one workspace is a name, not a choice", async () => {
  orgs.body = { items: [ACME] };
  render(<App />);
  expect(await screen.findByText("Acme")).toBeVisible();
  expect(screen.queryByRole("combobox", { name: "Workspace" })).toBeNull();
});

test("signing out in Settings goes back to the sign-in page, and a failure says why", async () => {
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  expect(await screen.findByText("dana@acme.example on https://locksmith.example.com")).toBeVisible();
  refuse.sign_out = "The keychain is locked.";
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("a request goes to Rust as a path, never with a token or an address", async () => {
  await api.GET("/v1/orgs", { params: { query: { limit: 5 } } });
  expect(calls).toEqual([["api", { method: "GET", path: "/v1/orgs?limit=5", body: null }]]);
});

test("a read runs again for its own topics, on open and on focus, and keeps the last answer when it fails", async () => {
  let n = 0;
  let fail = false;
  const read = async () => {
    if (fail) throw new Error("No connection");
    return ++n;
  };
  function Probe() {
    const { data, error } = useRead(read, ["approvals"]);
    return (
      <p>
        {data} {error}
      </p>
    );
  }
  render(<Probe />);
  await screen.findByText("1");
  await tell("live", ["syncs"]);
  expect(screen.getByText("1")).toBeVisible();
  await tell("live", ["approvals"]);
  expect(await screen.findByText("2")).toBeVisible();
  await tell("live", []);
  expect(await screen.findByText("3")).toBeVisible();
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(await screen.findByText("4")).toBeVisible();
  fail = true;
  await tell("live", []);
  expect(await screen.findByText("4 No connection")).toBeVisible();
});
