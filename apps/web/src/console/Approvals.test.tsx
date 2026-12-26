import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { AgentApproval } from "@locksmith/control-plane-client";
import { Approvals, callLine, matching, moreLine, passLine } from "./Approvals";
import { refreshNow } from "./live-updates";

const send = vi.hoisted(() => vi.fn());
vi.mock("./live", async (original) => ({ ...(await original<typeof import("./live")>()), send }));

const row = (over: Partial<AgentApproval> = {}): AgentApproval => ({
  id: "apv_abcdefghij1234",
  kind: "http",
  agent_id: "agt_1",
  agent_name: "billing-bot",
  session_id: null,
  requested_by: null,
  secret_id: "sec_1",
  secret_name: "STRIPE_KEY",
  preview: { method: "POST", host: "api.stripe.com", path: "/v1/refunds" },
  state: "open",
  approve_scope: null,
  decided_by: null,
  decided_at: null,
  decision_note: "",
  can_approve: true,
  chosen_approvers: false,
  approvals_needed: 1,
  approvals_given: 0,
  can_approve_once: true,
  can_approve_for_a_while: true,
  pass_until: null,
  spent_at: null,
  expires_at: "2026-12-20T10:00:00Z",
  created_at: "2026-12-19T10:00:00Z",
  ...over,
});

test("a call reads as method, host and path, and a search finds it by any of its words", () => {
  expect(callLine(row())).toBe("POST api.stripe.com/v1/refunds");
  expect(matching([row(), row({ id: "x", agent_name: "deploy" })], "billing refunds").map((r) => r.id)).toEqual([
    "apv_abcdefghij1234",
  ]);
  expect(passLine(row())).toBeNull();
  expect(
    passLine(row({ state: "approved", approve_scope: "call", pass_until: "2026-12-19T11:00:00Z", spent_at: "x" })),
  ).toBe("This call, once: used");
});

test("the waiting list loads open approvals and shows each call", async () => {
  const load = vi.fn(async () => [row()]);
  render(<Approvals say={vi.fn()} load={load} />);
  await waitFor(() => expect(screen.getByText("POST api.stripe.com/v1/refunds")).toBeTruthy());
  expect(load).toHaveBeenCalledWith("open");
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  expect(screen.getByText("Let billing-bot's call through?")).toBeTruthy();
  expect(screen.getByText("This call, once")).toBeTruthy();
});

test("the window shows a server for an agent identity and a bot for a user's agent", async () => {
  for (const [requested_by, glyph] of [
    [null, "lucide-server"],
    ["usr_1", "lucide-bot"],
  ] as const) {
    const { unmount } = render(<Approvals say={vi.fn()} load={async () => [row({ requested_by })]} />);
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(screen.getByRole("dialog").querySelector(`.${glyph}`)).toBeTruthy();
    unmount();
  }
});

test("a call an owner's or admin's limit holds can only be declined by the agent's own user", async () => {
  render(<Approvals say={vi.fn()} load={async () => [row({ can_approve: false })]} />);
  await waitFor(() => expect(screen.getByText(/An owner or admin set this limit/)).toBeTruthy());
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(screen.getByRole("button", { name: "Decline" })).toBeTruthy();
});

test("a call sent to chosen approvers says so to the agent's own user, who can still decline it", async () => {
  render(<Approvals say={vi.fn()} load={async () => [row({ can_approve: false, chosen_approvers: true })]} />);
  await waitFor(() => expect(screen.getByText(/This environment's approvers, or an owner or admin/)).toBeTruthy());
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(screen.getByRole("button", { name: "Decline" })).toBeTruthy();
});

test("declining a call uses one name from the button to the message", async () => {
  send.mockResolvedValueOnce(row({ state: "denied" }));
  const say = vi.fn();
  render(<Approvals say={say} load={async () => [row()]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Decline" }));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByText("Decline billing-bot's call?")).toBeTruthy();
  fireEvent.click(dialog.getByRole("button", { name: "Decline" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Declined billing-bot's call"));
});

test("a call that needs several approvals says how many it has, and is approved once", async () => {
  const two = row({ approvals_needed: 2, approvals_given: 1 });
  render(<Approvals say={vi.fn()} load={async () => [two]} />);
  await screen.findByText(/1 of 2 approvals/);
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("This needs 2 approvals and has 1");
  expect(screen.queryByRole("radio")).toBeNull();
});

test("whoever gave their approval is told that others have to", async () => {
  const mine = row({ can_approve: false, approvals_needed: 2, approvals_given: 1 });
  render(<Approvals say={vi.fn()} load={async () => [mine]} />);
  await screen.findByText(/1 of 2 approvals. It waits for other approvers/);
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
});

test("nothing waiting says so", async () => {
  render(<Approvals say={vi.fn()} load={async () => []} />);
  await waitFor(() => expect(screen.getByText("Nothing is waiting for a yes")).toBeTruthy());
});

test("whoever decides sees what the call sends, and what was left out of it", async () => {
  const body = { text: '{"amount":4200,"token":"[redacted]"}', bytes: 9216, truncated: true, redacted: true };
  const preview = { ...row().preview, body };
  const { unmount } = render(<Approvals say={vi.fn()} load={async () => [row({ preview })]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  expect(screen.getByLabelText("Request body").textContent).toBe(body.text);
  expect(screen.getByText("9.0 KB, only the start is shown, credentials cut out")).toBeTruthy();
  unmount();

  const image = { text: null, bytes: 512, truncated: false, redacted: false };
  render(<Approvals say={vi.fn()} load={async () => [row({ preview: { ...row().preview, body: image } })]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  expect(screen.queryByLabelText("Request body")).toBeNull();
  expect(screen.getByText("512 bytes, not shown: it is not plain text, or holds files or XML")).toBeTruthy();
});

test("whoever decides sees the query and headers, and is told what is not shown in full", async () => {
  const preview = {
    ...row().preview,
    truncated: true,
    query: { text: "all=true\nsig=[REDACTED]", truncated: true, redacted: true },
    headers: [
      { name: "stripe-account", text: "acct_12" },
      { name: "x-note", text: "long", truncated: true },
    ],
    headers_truncated: true,
  };
  render(<Approvals say={vi.fn()} load={async () => [row({ preview })]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  const shown = () => {
    expect(screen.getByLabelText("Request query").textContent).toBe("all=true\nsig=[REDACTED]");
    expect(screen.getByText("only the start is shown, credentials cut out")).toBeTruthy();
    expect(screen.getByLabelText("Request headers").textContent).toBe("stripe-account: acct_12\nx-note: long…");
    expect(screen.getByText(/there are more headers than are shown/)).toBeTruthy();
    expect(screen.getByText(/too long to show in full/i)).toBeTruthy();
  };
  shown();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByLabelText("Request query")).toBeNull());
  fireEvent.click(screen.getByText("POST api.stripe.com/v1/refunds"));
  await screen.findByLabelText("Request query");
  shown();
});

test("a link opens its approval: to decide while it waits, to read once it is decided", async () => {
  const waiting = render(<Approvals say={vi.fn()} focus={row().id} load={async () => [row()]} />);
  await screen.findByText("Let billing-bot's call through?");
  waiting.unmount();
  const done = row({ state: "denied", decided_at: "2026-12-19T11:00:00Z" });
  const load = vi.fn(async () => [done]);
  const decided = render(<Approvals say={vi.fn()} focus={done.id} load={load} />);
  await screen.findByText(/were deleted when this was decided/);
  expect(load).toHaveBeenCalledWith(undefined);
  decided.unmount();
  // Older than the list of every approval goes back, and still waiting.
  const old = row({ id: "apv_old" });
  const busy = render(
    <Approvals
      say={vi.fn()}
      focus="apv_old"
      load={async (s) => (s === "open" ? [old] : [row({ state: "approved" })])}
    />,
  );
  await screen.findByText("Let billing-bot's call through?");
  busy.unmount();
  const say = vi.fn();
  render(<Approvals say={say} focus="apv_gone" load={async () => [row()]} />);
  await waitFor(() => expect(say).toHaveBeenCalledWith(expect.stringContaining("isn't yours to see")));
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("a delete can be approved once, not for a while", async () => {
  const preview = { ...row().preview, method: "DELETE" };
  render(<Approvals say={vi.fn()} load={async () => [row({ preview, can_approve_for_a_while: false })]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  expect(screen.queryByRole("radio")).toBeNull();
  expect(screen.getByText(/Deletes are approved one at a time/)).toBeTruthy();
});

test("an answer for a filter the user has left is dropped", async () => {
  let late!: (rows: AgentApproval[]) => void;
  const load = vi
    .fn<(state?: AgentApproval["state"]) => Promise<AgentApproval[]>>()
    .mockResolvedValueOnce([row()])
    .mockReturnValueOnce(new Promise((done) => (late = done)))
    .mockResolvedValue([]);
  render(<Approvals say={vi.fn()} load={load} />);
  await screen.findByText("POST api.stripe.com/v1/refunds");
  refreshNow(); // the server said the approvals changed
  expect(load).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole("combobox", { name: "State" }));
  fireEvent.click(await screen.findByRole("option", { name: "Approved" }));
  await waitFor(() => expect(load).toHaveBeenLastCalledWith("approved"));
  await act(async () => late([row()]));
  expect(screen.queryByText("POST api.stripe.com/v1/refunds")).toBeNull();
});

const push = (over: object = {}) =>
  row({
    kind: "git_push",
    can_approve_for_a_while: false,
    preview: {
      method: "PUSH",
      host: "github.com",
      path: "/acme/app",
      action: {
        kind: "git_push",
        updates: [
          { ref: "refs/heads/old", old: "a".repeat(40), change: "delete" },
          { ref: "refs/heads/main", old: "b".repeat(40), new: "c".repeat(40), change: "force" },
          { ref: "refs/tags/v1", new: "d".repeat(40), change: "create" },
        ],
        more: 2,
        ...over,
      },
    },
  });

test("a held push shows each branch and tag it changes, and is approved once", async () => {
  render(<Approvals say={vi.fn()} load={async () => [push({ options: ["ci.skip"] })]} />);
  expect(await screen.findByText("Push to github.com/acme/app")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  expect(screen.getByText("Let billing-bot's push through?")).toBeTruthy();
  const changes = [...screen.getByLabelText("Changes of this push").children].map((li) => li.textContent);
  expect(changes).toEqual([
    "Deletes branch old (aaaaaaa)",
    "May drop commits from branch main (bbbbbbb to ccccccc)",
    "Creates tag v1 (ddddddd)",
    "And 2 more that only add",
  ]);
  expect(screen.getByText("ci.skip")).toBeTruthy();
  expect(screen.queryByRole("radio")).toBeNull();
  expect(screen.getByText(/This push, once\. The same branches, tags and commits/)).toBeTruthy();
});

test("when only deletes fit in the list, the rest is not said to be harmless", () => {
  const { action } = push().preview;
  if (action?.kind !== "git_push") throw new Error("not a push");
  expect(moreLine({ ...action, updates: action.updates.slice(0, 2) })).toMatch(/may also delete/);
});

test("a connection to a database is approved for a while only", async () => {
  const a = row({
    kind: "database",
    can_approve_once: false,
    preview: {
      method: "CONNECT",
      host: "db.example.com",
      path: "/billing",
      action: { kind: "database", database: "billing", role: "app" },
    },
  });
  expect(passLine({ ...a, state: "approved", approve_scope: "rule", pass_until: "2026-12-19T11:00:00Z" })).toMatch(
    /^Connections to this database as this user, until /,
  );
  render(<Approvals say={vi.fn()} load={async () => [a]} />);
  expect(await screen.findByText("Connect to billing on db.example.com as app")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  expect(screen.getByText("Let billing-bot connect to this database?")).toBeTruthy();
  expect(screen.queryByRole("radio")).toBeNull();
  expect(screen.getByLabelText("For how long")).toBeTruthy();
});

test("a held SSH login names the server and user, and is approved for a while", async () => {
  const a = row({
    kind: "ssh",
    can_approve_once: false,
    preview: {
      method: "CONNECT",
      host: "web-1.example.com",
      path: "/",
      action: { kind: "ssh", user: "deploy", port: 2222 },
    },
  });
  expect(callLine({ preview: { ...a.preview, action: { kind: "ssh", user: "deploy", port: 22 } } })).toBe(
    "Log in to web-1.example.com as deploy",
  );
  render(<Approvals say={vi.fn()} load={async () => [a]} />);
  expect(await screen.findByText("Log in to web-1.example.com as deploy on port 2222")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  expect(screen.getByText("2222")).toBeTruthy();
  expect(screen.getByText("Let billing-bot log in to this server?")).toBeTruthy();
  expect(screen.queryByRole("radio")).toBeNull();
  expect(screen.getByLabelText("For how long")).toBeTruthy();
});

test("held cloud credentials show the role and what they allow", async () => {
  const role = "arn:aws:iam::111122223333:role/deploy";
  const a = (allows?: string[]) =>
    row({
      kind: "cloud_credentials",
      preview: {
        method: "ASSUME",
        host: "sts.amazonaws.com",
        path: `/${role}`,
        action: { kind: "cloud_credentials", provider: "aws", role, region: "eu-west-1", duration_secs: 900, allows },
      },
    });
  const { unmount } = render(<Approvals say={vi.fn()} load={async () => [a(["s3:GetObject"])]} />);
  fireEvent.click(await screen.findByText(`AWS credentials for ${role}`));
  expect(await screen.findByText("s3:GetObject")).toBeTruthy();
  expect(screen.getByText("15 minutes")).toBeTruthy();
  expect(screen.queryByText(/Locksmith cuts credentials out/)).toBeNull();
  unmount();
  render(<Approvals say={vi.fn()} load={async () => [a()]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  expect(screen.getByText("Everything the role may do")).toBeTruthy();
  expect(screen.getByText("The same credentials, each time it asks, for a while")).toBeTruthy();
});

test("held Google Cloud credentials name the service account", async () => {
  const account = "reports@acme-prod.iam.gserviceaccount.com";
  const allows = ["Everything this service account can do"];
  const a = row({
    kind: "cloud_credentials",
    preview: {
      method: "ASSUME",
      host: "iamcredentials.googleapis.com",
      path: `/${account}`,
      action: { kind: "cloud_credentials", provider: "gcp", role: account, duration_secs: 900, allows },
    },
  });
  render(<Approvals say={vi.fn()} load={async () => [a]} />);
  fireEvent.click(await screen.findByText(`Google Cloud credentials for ${account}`));
  expect(await screen.findByText("Everything this service account can do")).toBeTruthy();
  expect(screen.getByText("15 minutes")).toBeTruthy();
});
