import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { act } from "react";
import { afterEach, beforeEach, expect, test } from "vitest";
import { mockApp, tell } from "../app-mock";
import type { Session } from "../lib/bridge";
import agentSamples from "../pages/agents/sample";
import approvalSamples from "../pages/approvals/sample";
import type { Agent } from "../pages/agents/computer";
import type { Approval } from "../pages/approvals/words";
import { Panel } from "./Panel";

const [HTTP, PUSH, DATABASE] = approvalSamples["GET /v1/agent-approvals"].items as [Approval, Approval, Approval];

let session: Session;
let agents: Agent[] | null;
let list: { status: number; body: unknown };
let calls: [string, unknown][];
/** The system's question about an approval. */
let question: () => unknown;

beforeEach(() => {
  session = { signed_in: true, server: "https://locksmith.example.com", workspace: "org_acme" };
  agents = agentSamples["plugin:agents|agents"]();
  list = { status: 200, body: { items: [HTTP] } };
  calls = [];
  question = () => "approved";
  mockApp((command, args) => {
    const path = command === "api" ? String((args as { path: string }).path) : "";
    if (command === "session") return session;
    if (command === "plugin:agents|agents") return agents;
    if (command === "plugin:recordings|working_here") return null;
    if (path.startsWith("/v1/orgs")) return { status: 200, body: '{"items":[{"id":"org_acme","name":"Acme"}]}' };
    if (path.startsWith("/v1/agent-approvals?")) return { status: list.status, body: JSON.stringify(list.body) };
    calls.push([path || command, path ? undefined : args]);
    return command === "plugin:presence|approve" ? question() : { status: 200, body: "{}" };
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const waiting = async (items: Approval[]) => {
  list.body = { items };
  await tell("live", ["approvals"]);
};

test("shows who works now, in which workspace, and approves the request that waits", async () => {
  render(<Panel />);
  expect(await screen.findByRole("heading", { name: "4 agents running" })).toBeVisible();
  expect(await screen.findByText("Acme")).toBeVisible();
  expect(screen.getByText("Cursor")).toBeVisible();
  expect(screen.queryByText("Gemini CLI")).toBeNull(); // not running
  await userEvent.click(await button("Approve"));
  expect(await screen.findByRole("status")).toHaveTextContent("Approved: once.");
  expect(calls).toEqual([["plugin:presence|approve", { id: HTTP.id, pass: { scope: "call" } }]]);
});

test("denies, and goes to the next request only when the user does", async () => {
  list.body = { items: [HTTP, PUSH, DATABASE] };
  render(<Panel />);
  expect(await button("2 more are waiting")).toBeVisible();
  list.body = { items: [PUSH, DATABASE] };
  await userEvent.click(await button("Decline"));
  expect(await screen.findByRole("status")).toHaveTextContent(/declined/i);
  expect(calls).toEqual([[`/v1/agent-approvals/${HTTP.id}/deny`, undefined]]);
  await userEvent.click(await button("Next request"));
  expect(await button("Approve")).toBeVisible();
  await userEvent.click(await button("1 more is waiting"));
  expect(calls.at(-1)).toEqual(["plugin:panel|open_window", { page: "approvals" }]);
});

test("says when someone else answered, and forgets it when the panel is opened again", async () => {
  render(<Panel />);
  await button("Approve");
  await waiting([]);
  expect(await screen.findByText("This request is no longer waiting.")).toBeVisible();
  await tell("panel-opened");
  expect(await screen.findByText("Nothing is waiting for you.")).toBeVisible();
});

test("a new request replaces the open one only when that one is answered", async () => {
  render(<Panel />);
  await button("Approve");
  await waiting([PUSH, HTTP]);
  expect(await button("1 more is waiting")).toBeVisible();
  await tell("panel-opened");
  await userEvent.click(await button("Approve"));
  await waitFor(() => expect(calls[0]).toEqual(["plugin:presence|approve", { id: HTTP.id, pass: { scope: "call" } }]));
});

test("a request that goes while the system asks about it is not replaced under the pointer", async () => {
  let answer = (_: string) => {};
  question = () => new Promise((r) => (answer = r));
  render(<Panel />);
  await userEvent.click(await button("Approve"));
  await waiting([PUSH]);
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(screen.queryByRole("button", { name: "Decline" })).toBeNull();
  expect(await button("Next request")).toBeVisible();
  await act(async () => answer("approved"));
  expect(screen.getByText(/api\.stripe\.com/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Decline" })).toBeNull();
});

test("a refresh that fails leaves the open request and what became of it", async () => {
  render(<Panel />);
  await button("Approve");
  list = { status: 503, body: { title: "Locksmith is busy" } };
  await tell("live", ["approvals"]);
  expect(await screen.findByRole("alert")).toBeVisible();
  await userEvent.click(await button("Approve"));
  expect(await screen.findByRole("status")).toHaveTextContent("Approved: once.");
  expect(screen.getByRole("alert")).toBeVisible();
});

test("signed out, it leads to the window, and follows a sign-in", async () => {
  session = { signed_in: false, server: null, workspace: null };
  render(<Panel />);
  await userEvent.click(await button("Sign in"));
  expect(calls).toEqual([["plugin:panel|open_window", { page: "home" }]]);
  session = { signed_in: true, server: "https://locksmith.example.com", workspace: "org_acme" };
  await tell("live", []);
  expect(await screen.findByRole("heading", { name: "4 agents running" })).toBeVisible();
  session = { signed_in: false, server: null, workspace: null };
  await tell("signed-out");
  expect(await button("Sign in")).toBeVisible();
});

test("counts none and one, and says when Locksmith cannot be reached", async () => {
  agents = null;
  list = { status: 503, body: { title: "Locksmith is busy" } };
  render(<Panel />);
  expect(await screen.findByRole("heading", { name: "Looking for agents" })).toBeVisible();
  expect(await screen.findByRole("alert")).toBeVisible();
  agents = [];
  await tell("agents");
  expect(await screen.findByRole("heading", { name: "No agents running" })).toBeVisible();
  agents = agentSamples["plugin:agents|agents"]().slice(0, 1);
  await tell("agents");
  expect(await screen.findByRole("heading", { name: "1 agent running" })).toBeVisible();
  await tell("offline");
  expect(screen.getByText(/cannot be reached/)).toBeVisible();
  // The recorder on this computer says nothing about the server.
  await tell("live", ["recordings"]);
  expect(screen.getByText(/cannot be reached/)).toBeVisible();
  await tell("live", ["approvals"]);
  expect(screen.queryByText(/cannot be reached/)).toBeNull();
});

test("Escape closes it", async () => {
  render(<Panel />);
  await button("Open Locksmith");
  await userEvent.keyboard("{Escape}");
  expect(calls).toContainEqual(["plugin:panel|close", {}]);
});
