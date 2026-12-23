import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { AgentApproval } from "@locksmith/control-plane-client";
import { Approvals, callLine, matching, passLine } from "./Approvals";
import { refreshNow } from "./live-updates";

const row = (over: Partial<AgentApproval> = {}): AgentApproval => ({
  id: "apv_abcdefghij1234",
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

test("a call an owner's or admin's limit holds can only be refused by the agent's own user", async () => {
  render(<Approvals say={vi.fn()} load={async () => [row({ can_approve: false })]} />);
  await waitFor(() => expect(screen.getByText(/An owner or admin set this limit/)).toBeTruthy());
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(screen.getByRole("button", { name: "Deny" })).toBeTruthy();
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
