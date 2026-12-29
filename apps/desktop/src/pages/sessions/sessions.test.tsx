import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { mockApp, tell } from "../../app-mock";
import { Page, useCount } from ".";
import { actionsOf } from "./actions";
import sample from "./sample";

let answers: Record<string, unknown>;
let refused: Set<string>;
let asked: string[];

beforeEach(() => {
  answers = {
    ...structuredClone(sample),
    "GET /v1/secrets": {
      items: [
        { id: "sec_1", name: "STRIPE_SECRET_KEY" },
        { id: "sec_2", name: "GITHUB_TOKEN" },
      ],
    },
  };
  refused = new Set();
  asked = [];
  mockApp((_, args) => {
    const { method, path } = args as { method: string; path: string };
    const key = `${method} ${path.split("?")[0]}`;
    asked.push(`${method} ${path}`);
    if (refused.has(key)) return { status: 403, body: JSON.stringify({ detail: `Refused: ${key}` }) };
    const next = answers[`${method} ${path}`];
    if (next) return { status: 200, body: JSON.stringify(next) };
    return key in answers ? { status: 200, body: JSON.stringify(answers[key]) } : { status: 204, body: "" };
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

test("lists the live sessions first and shows what the first one did, with the secret's name", async () => {
  render(<Page />);
  const list = await screen.findByRole("list", { name: "Sessions" });
  expect(
    within(list)
      .getAllByRole("button")
      .map((b) => b.dataset.state),
  ).toEqual(["live", "live", "expired"]);
  const actions = await screen.findByRole("list", { name: "Actions" });
  const lines = within(actions).getAllByRole("listitem");
  expect(lines).toHaveLength(5);
  expect(lines[0]).toHaveTextContent("POST api.stripe.com");
  expect(lines[0]).toHaveTextContent("Waits for approvalSTRIPE_SECRET_KEY");
  expect(lines[4]).toHaveTextContent("AWS credentials in eu-west-1");
  expect(lines[4]).toHaveTextContent("Denied: No grant");
  expect(asked).toContain("GET /v1/audit/events?session=se_1&limit=200");
});

test("leaves out the sessions of other users' agents", async () => {
  answers["GET /v1/agents"] = {
    items: [
      { id: "agt_codex", owner_user_id: "usr_dana" },
      { id: "agt_claude", owner_user_id: "usr_x" },
    ],
  };
  render(<Page />);
  const list = await screen.findByRole("list", { name: "Sessions" });
  expect(within(list).getAllByRole("button")).toHaveLength(1);
  expect(list).toHaveTextContent("Codex");
});

test("finds the user's agents on every page of a large workspace", async () => {
  const [claude, codex] = sample["GET /v1/agents"].items;
  answers["GET /v1/agents"] = { items: [codex], next: "c2" };
  answers["GET /v1/agents?limit=100&cursor=c2"] = { items: [claude], next: null };
  render(<Page />);
  const list = await screen.findByRole("list", { name: "Sessions" });
  expect(within(list).getAllByRole("button")).toHaveLength(3);
});

test("revokes the session the user chose, also when another one becomes the first meanwhile", async () => {
  render(<Page />);
  await userEvent.click(await screen.findByRole("button", { name: "Revoke session" }));
  const sessions = structuredClone(sample["GET /v1/agent-sessions"].items);
  sessions[1]!.last_seen_at = new Date().toISOString();
  answers["GET /v1/agent-sessions"] = { items: sessions };
  await tell("live", ["sessions"]);
  await screen.findByRole("region", { name: "Codex", hidden: true });
  const dialog = screen.getByRole("alertdialog", { name: "Revoke this session of Claude Code?" });
  await userEvent.click(within(dialog).getByRole("button", { name: "Revoke session" }));
  expect(asked).toContain("POST /v1/agent-sessions/se_1/revoke");
  expect(asked).not.toContain("POST /v1/agent-sessions/se_2/revoke");
});

test("another session's actions open when it is picked, and an ended one cannot be revoked", async () => {
  render(<Page />);
  const list = await screen.findByRole("list", { name: "Sessions" });
  await userEvent.click(within(list).getAllByRole("button")[2]!);
  expect(asked).toContain("GET /v1/audit/events?session=se_3&limit=200");
  expect(screen.queryByRole("button", { name: "Revoke session" })).toBeNull();
});

test("revokes a session only after the user confirms, and says when it was refused", async () => {
  render(<Page />);
  await userEvent.click(await screen.findByRole("button", { name: "Revoke session" }));
  expect(asked).not.toContain("POST /v1/agent-sessions/se_1/revoke");
  refused.add("POST /v1/agent-sessions/se_1/revoke");
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Revoke session" }));
  expect(await screen.findByText("Refused: POST /v1/agent-sessions/se_1/revoke")).toBeVisible();
  refused.clear();
  await userEvent.click(await screen.findByRole("button", { name: "Revoke session" }));
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Revoke session" }));
  expect(screen.queryByText(/Refused/)).toBeNull();
});

test("says so when there is nothing, and why when the server refuses", async () => {
  answers["GET /v1/agent-sessions"] = { items: [] };
  const { unmount } = render(<Page />);
  expect(await screen.findByText("No sessions yet")).toBeVisible();
  unmount();
  refused.add("GET /v1/agent-sessions");
  render(<Page />);
  expect(await screen.findByText("Refused: GET /v1/agent-sessions")).toBeVisible();
});

test("actions show without secret names, and say when they cannot be read", async () => {
  refused.add("GET /v1/secrets");
  const { unmount } = render(<Page />);
  expect(await screen.findByText("Waits for approval")).toBeVisible();
  unmount();
  refused.add("GET /v1/audit/events");
  render(<Page />);
  expect(await screen.findByText("Refused: GET /v1/audit/events")).toBeVisible();
});

test("counts the live sessions", async () => {
  function Count() {
    return <p>{useCount()}</p>;
  }
  render(<Count />);
  expect(await screen.findByText("2")).toBeVisible();
});

test("reads each kind of event in words, and a call with its answer as one line", () => {
  const e = (id: string, kind: string, outcome: string, attrs: object = {}) =>
    ({
      id,
      kind,
      outcome,
      attrs,
      at: "",
      seq: 1,
      category: "gateway",
      actor: "",
      digest: "",
      prev_digest: "",
    }) as never;
  const read = (...events: never[]) => actionsOf(events, new Map()).map((a) => `${a.title}: ${a.result}`);
  expect(
    read(
      e("3", "relay.outcome", "error", { status: { int: 502 }, host: { host: "a.example" }, attempt_id: { id: "2" } }),
      e("2", "relay.attempt", "pending", { host: { host: "a.example" } }),
      e("1", "relay.attempt", "pending", { method: "get", host: "b.example" }),
    ),
  ).toEqual(["Request to a.example: Error (502)", "GET b.example: No answer yet"]);
  expect(
    read(
      e("1", "gcp.credentials.issued", "ok"),
      e("2", "db.session.closed", "ok", { host: "db.example" }),
      e("3", "mcp.upstream_call", "ok", { tool: "create_issue", upstream: "linear" }),
      e("4", "git.denied", "denied", { reason: "denied" }),
      e("5", "agent.refused", "denied"),
      e("6", "mcp.upstream_call", "denied", { tool: "delete_issue", decision: "hold" }),
    ),
  ).toEqual([
    "Google Cloud credentials: Allowed",
    "Postgres session closed on db.example: Allowed",
    "create_issue on linear: Allowed",
    "Git request: Denied",
    "Agent refused: Denied",
    "delete_issue: Waits for approval",
  ]);
  const ends = (...events: never[]) =>
    actionsOf(events, new Map()).map((a) => [a.result, a.end, a.tone].filter(Boolean).join(", "));
  expect(
    ends(
      e("1", "relay.outcome", "ok", { status: { int: 200 } }),
      e("2", "relay.outcome", "ok", { status: { int: 500 } }),
      e("3", "db.session.closed", "ok", { reason: "client_closed" }),
      e("4", "db.session.closed", "ok", { reason: "revoked" }),
      e("5", "mcp.input_answered", "ok", { action: "accept" }),
      e("6", "mcp.input_answered", "ok", { action: "decline" }),
      e("7", "relay.denied", "denied", { reason: "no_grant" }),
      e("8", "relay.attempt", "pending"),
    ),
  ).toEqual([
    "Answered 200, done",
    "Answered 500, failed, warning",
    "Client closed, neutral",
    "Revoked, failed, warning",
    "Answered, done",
    "Declined, neutral",
    "Denied: No grant, failed, danger",
    "No answer yet, waiting, warning",
  ]);
});
