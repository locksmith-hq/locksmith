import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { mockApp, tell } from "../../app-mock";
import { Page, useCount } from ".";
import sample from "./sample";
import { moreLine, title, updateLine, type Approval } from "./words";

const [HTTP, PUSH, DATABASE] = sample["GET /v1/agent-approvals"].items as [Approval, Approval, Approval];

let list: { status: number; body: unknown };
/** What a command, or a `POST` by its path, answers; a thrown one is an error. */
let answers: Record<string, () => unknown>;
let calls: [string, Record<string, unknown>][];

beforeEach(() => {
  list = { status: 200, body: { items: [HTTP, PUSH, DATABASE] } };
  calls = [];
  answers = { "plugin:presence|approve": () => "approved" };
  mockApp((command, args) => {
    const a = args as Record<string, unknown>;
    if (command === "api" && a.method === "GET" && String(a.path).startsWith("/v1/agent-approvals?"))
      return { status: list.status, body: JSON.stringify(list.body) };
    calls.push([command, a]);
    return (answers[command === "api" ? String(a.path) : command] ?? (() => ({ status: 200, body: "{}" })))();
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const button = (name: string | RegExp) => screen.getByRole("button", { name });
const change = async (items: Approval[]) => {
  list.body = { items };
  await tell("live", ["approvals"]);
};
const allow = async (name: string) => {
  await userEvent.click(screen.getByRole("combobox", { name: "Allow" }));
  await userEvent.click(await screen.findByRole("option", { name }));
};

test("shows what the newest request would send, and approves it once through the system's question", async () => {
  render(<Page />);
  expect(await screen.findByLabelText("Body")).toHaveTextContent("amount=4900");
  expect(screen.getByText("POST api.stripe.com/v1/refunds", { selector: "dd *" })).toBeVisible();
  let confirm = (_: string) => {};
  answers["plugin:presence|approve"] = () => new Promise((r) => (confirm = r));
  await userEvent.click(button("Approve"));
  expect(button("Confirm that it is you")).toBeDisabled();
  expect(button("Decline")).toBeDisabled();
  confirm("approved");
  expect(await screen.findByRole("status")).toHaveTextContent("Approved: once. Claude Code can try again now.");
  expect(calls).toEqual([["plugin:presence|approve", { id: "apv_1", pass: { scope: "call" } }]]);
});

test.each([
  ["the system asks about it", "Approve", "plugin:presence|approve", "approved", "Approved: once."],
  ["it is being declined", "Decline", "/v1/agent-approvals/apv_1/deny", { status: 200, body: "{}" }, "Declined."],
])("no other request can be opened while %s", async (_, name, command, answer, said) => {
  render(<Page />);
  await screen.findByLabelText("Body");
  let finish = (_: unknown) => {};
  answers[command] = () => new Promise((r) => (finish = r));
  await userEvent.click(button(name));
  await userEvent.click(button(/Codex/));
  expect(button(/Codex/)).toBeDisabled();
  expect(screen.getByText("POST api.stripe.com/v1/refunds", { selector: "dd *" })).toBeVisible();
  finish(answer);
  expect(await screen.findByRole("status")).toHaveTextContent(said);
  // The next one is still to be answered.
  await userEvent.click(button(/Codex/));
  expect(screen.queryByRole("status")).toBeNull();
  expect(button("Approve")).toBeEnabled();
});

test("approves requests like it for as long as the user chose", async () => {
  render(<Page />);
  await screen.findByLabelText("Body");
  await allow("For 4 hours");
  expect(screen.getByText(/may differ, and you won't see them/)).toBeVisible();
  await userEvent.click(button("Approve"));
  await screen.findByRole("status");
  expect(calls[0]![1]).toEqual({ id: "apv_1", pass: { scope: "rule", minutes: 240 } });
});

test("a question the user closed approves nothing and says so", async () => {
  answers["plugin:presence|approve"] = () => {
    throw { kind: "denied", message: "You did not confirm, so nothing was approved." };
  };
  render(<Page />);
  await screen.findByLabelText("Body");
  await userEvent.click(button("Approve"));
  expect(await screen.findByRole("alert")).toHaveTextContent("nothing was approved");
  expect(button("Approve")).toBeEnabled();
});

test("denying is one click, and never approves", async () => {
  render(<Page />);
  await screen.findByLabelText("Body");
  await userEvent.click(button("Decline"));
  expect(await screen.findByRole("status")).toHaveTextContent("Declined.");
  expect(calls).toEqual([["api", { method: "POST", path: "/v1/agent-approvals/apv_1/deny", body: "{}" }]]);
});

test("a request with chosen approvers says who approves it", async () => {
  list.body = { items: [{ ...HTTP, can_approve: false, chosen_approvers: true }] };
  render(<Page />);
  expect(await screen.findByText(/This environment's approvers, or an owner or admin, approve it/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(button("Decline")).toBeEnabled();
});

test("a request that needs several approvals says how many it has, and waits for the rest", async () => {
  list.body = { items: [{ ...HTTP, approvals_needed: 3, approvals_given: 1 }] };
  answers["plugin:presence|approve"] = () => ({ waiting: { left: 1 } });
  render(<Page />);
  expect(await screen.findByText("1 of 3")).toBeVisible();
  await userEvent.click(button("Approve"));
  expect(await screen.findByRole("status")).toHaveTextContent(
    "Approval recorded. Claude Code waits for 1 more approval.",
  );
});

test("whoever gave their approval can only decline what waits for the others", async () => {
  list.body = { items: [{ ...HTTP, can_approve: false, approvals_needed: 2, approvals_given: 1 }] };
  render(<Page />);
  expect(await screen.findByText(/It waits for other approvers/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
});

test("a request an owner's limit holds can only be declined", async () => {
  render(<Page />);
  await userEvent.click(await screen.findByRole("button", { name: /Cursor/ }));
  expect(screen.getByText(/An owner or admin set this limit/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(button("Decline")).toBeEnabled();
  expect(screen.getByText("reporting")).toBeVisible();
});

test("a push names each branch it changes, and can be approved once only", async () => {
  render(<Page />);
  await userEvent.click(await screen.findByRole("button", { name: /Codex/ }));
  const changes = within(screen.getByRole("list", { name: "Changes" })).getAllByRole("listitem");
  expect(changes.map((c) => c.textContent)).toEqual([
    "Deletes branch old-checkout (1a2b3c4)",
    "Adds commits to branch main",
  ]);
  expect(screen.getByRole("combobox", { name: "Allow" })).toBeDisabled();
});

test("the open request stays when others come and go, and says when it was answered elsewhere", async () => {
  render(<Page />);
  await screen.findByLabelText("Body");
  await change([PUSH, HTTP]);
  await waitFor(() => expect(screen.getAllByRole("listitem")[0]).toHaveTextContent("Codex"));
  expect(screen.getByRole("heading", { name: "Claude Code" })).toBeVisible();
  await change([PUSH]);
  expect(await screen.findByRole("status")).toHaveTextContent("no longer waiting");
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  await userEvent.click(button(/Codex/));
  expect(screen.getByRole("heading", { name: "Codex" })).toBeVisible();
  await change([]);
  expect(await screen.findByText("Nothing else is waiting for you.")).toBeVisible();
});

test("an approval that needs a code asks for the emailed one, then approves again", async () => {
  let entered = false;
  answers["plugin:presence|approve"] = () => (entered ? "approved" : "code_needed");
  answers["/v1/me/sign-in-code"] = () => ({ status: 200, body: JSON.stringify({ authenticator: false }) });
  answers["plugin:presence|enter_code"] = () => {
    if (calls.at(-1)![1].code !== "042917") throw { kind: "bad_request", message: "That code is not right." };
    entered = true;
  };
  render(<Page />);
  await screen.findByLabelText("Body");
  await userEvent.click(button("Approve"));
  expect(await screen.findByText(/Enter the code we emailed you/)).toBeVisible();
  const field = screen.getByRole("textbox", { name: /Code/ });
  await userEvent.type(field, "111111");
  expect(await screen.findByText("That code is not right.")).toBeVisible();
  await userEvent.click(button("Send another code"));
  await userEvent.type(field, "042917");
  expect(await screen.findByRole("status")).toHaveTextContent("Approved");
  expect(calls.filter(([c]) => c === "plugin:presence|send_code")).toHaveLength(2);
});

test("a user with an authenticator app is sent no code, and closing the window approves nothing", async () => {
  answers["plugin:presence|approve"] = () => "code_needed";
  answers["/v1/me/sign-in-code"] = () => ({ status: 200, body: JSON.stringify({ authenticator: true }) });
  render(<Page />);
  await screen.findByLabelText("Body");
  await userEvent.click(button("Approve"));
  expect(await screen.findByText(/from your authenticator app/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Send another code" })).toBeNull();
  await userEvent.click(button("Use a recovery code"));
  expect(screen.getByText(/one of your recovery codes/)).toBeVisible();
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(calls.map(([c]) => c)).toEqual(["plugin:presence|approve", "api"]);
  expect(button("Approve")).toBeEnabled();
});

test("says when nothing waits, and why a list could not be read", async () => {
  list = { status: 503, body: { title: "Locksmith is starting" } };
  render(<Page />);
  expect(await screen.findByText("Locksmith is starting")).toBeVisible();
  list = { status: 200, body: { items: [] } };
  await userEvent.click(button("Try again"));
  expect(await screen.findByText("Nothing is waiting for you")).toBeVisible();
});

test("counts what waits", async () => {
  const Count = () => <p>{useCount()}</p>;
  render(<Count />);
  expect(await screen.findByText("3")).toBeVisible();
});

test("tells what was left out of a request, and what cloud credentials allow", async () => {
  const cut: Approval = {
    ...HTTP,
    preview: {
      ...HTTP.preview,
      truncated: true,
      query: { text: "token=[REDACTED]", truncated: true, redacted: true },
      headers: [{ name: "x-long", text: "abc", truncated: true }],
      headers_truncated: true,
      body: { text: null, bytes: 2048, truncated: false, redacted: false },
    },
  };
  const cloud: Approval = {
    ...HTTP,
    id: "apv_4",
    agent_name: "Gemini",
    kind: "cloud_credentials",
    preview: {
      method: "ASSUME",
      host: "sts.amazonaws.com",
      path: "/",
      action: {
        kind: "cloud_credentials",
        provider: "aws",
        role: "arn:aws:iam::1:role/ci",
        region: "eu-west-1",
        duration_secs: 900,
        allows: ["s3:GetObject"],
      },
    },
  };
  list.body = { items: [cut, cloud] };
  render(<Page />);
  for (const text of [
    /only its start is shown/,
    "only the start is shown, credentials cut out",
    /there are more headers than are shown, a value ending in …/,
    /2.0 KB, not shown/,
  ])
    expect(await screen.findByText(text)).toBeVisible();
  await userEvent.click(button(/Gemini/));
  expect(screen.getByText("s3:GetObject")).toBeVisible();
  expect(screen.getByText("15 minutes")).toBeVisible();
});

test("the words for each kind of request", () => {
  expect([HTTP, PUSH, DATABASE].map(title)).toEqual([
    "POST api.stripe.com/v1/refunds",
    "Push to github.com/acme/web",
    "Connect to orders on db.acme.example",
  ]);
  const google = { kind: "cloud_credentials", provider: "gcp", role: "ci@acme", duration_secs: 60 } as const;
  expect(title({ preview: { ...HTTP.preview, action: google } })).toBe("Google Cloud credentials for ci@acme");
  expect(updateLine({ ref: "refs/tags/v1", change: "force", old: "a".repeat(40), new: "b".repeat(40) })).toBe(
    "May drop commits from tag v1 (aaaaaaa to bbbbbbb)",
  );
  const push = (change: "delete" | "create", more: number) =>
    moreLine({ kind: "git_push", updates: [{ ref: "refs/heads/a", change }], more });
  expect(push("delete", 2)).toBe("And 2 more, which may also delete or drop commits");
  expect(push("create", 2)).toBe("And 2 more that only add");
  expect(push("create", 0)).toBeUndefined();
});

test("an SSH login names the server and the user, and is approved for a while", async () => {
  const action = { kind: "ssh", user: "deploy", port: 2222 } as const;
  const preview = { method: "CONNECT", host: "web-1.acme.example", path: "/", action };
  const login: Approval = { ...HTTP, kind: "ssh", can_approve_once: false, preview };
  expect(title(login)).toBe("Log in to web-1.acme.example as deploy");
  list.body = { items: [login] };
  render(<Page />);
  expect(await screen.findByText("web-1.acme.example", { selector: "dd *, dd" })).toBeVisible();
  expect(screen.getByText("2222")).toBeVisible();
  expect(screen.getByText(/won't see the commands/)).toBeVisible();
  await userEvent.click(button("Approve"));
  await screen.findByRole("status");
  expect(calls[0]![1]).toEqual({ id: "apv_1", pass: { scope: "rule", minutes: 15 } });
});
