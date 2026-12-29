import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import * as seed from "./data";
import * as live from "./live";
import { changed } from "./live-updates";
import { paid } from "./paid";
import { SessionPage } from "./SessionPage";
import type { Action } from "./session-actions";

const open = (id: string, sessions = seed.sessions) => {
  const revoke = vi.fn();
  render(<SessionPage id={id} db={{ sessions, agents: seed.agents, revoke }} />);
  return { revoke, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};
const about = () => within(screen.getByLabelText("About this session"));

afterEach(() => {
  vi.restoreAllMocks();
  delete paid.pages["sessions/recordings"];
});

test("a live session says whose agent it is, what it uses and its conversation, and can be revoked", async () => {
  const { user, revoke } = open("se_8f2a1c04Kd3xQm");
  expect(about().getByText("tomer@acme.example's agent")).toBeInTheDocument();
  expect(about().getByText("OPENAI_API_KEY, STRIPE_SECRET_KEY in acme-api / production")).toBeInTheDocument();
  expect(about().getByText("0d6f2a4e-91c7-4b1e-8a35-5f2c7be0a914")).toBeInTheDocument();
  expect(about().getByText("se_8f2a1c04Kd3xQm")).toBeInTheDocument();
  expect(about().getByText("214")).toBeInTheDocument();
  expect(about().getByText("203.0.113.24")).toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Revoke session" }));
  const ask = await screen.findByRole("alertdialog", { name: "Revoke this session?" });
  expect(revoke).not.toHaveBeenCalled();
  await user.click(within(ask).getByRole("button", { name: "Revoke session" }));
  expect(revoke).toHaveBeenCalledWith(["se_8f2a1c04Kd3xQm"]);
});

test("a build with recordings shows those of the session's conversation", () => {
  const asked = vi.fn((_: { conversation: string | null }) => <a href="#/recorded">Recorded</a>);
  paid.pages["sessions/recordings"] = asked;
  open("se_8f2a1c04Kd3xQm");
  expect(about().getByRole("link", { name: "Recorded" })).toBeInTheDocument();
  expect(asked.mock.lastCall![0]).toEqual({ conversation: "0d6f2a4e-91c7-4b1e-8a35-5f2c7be0a914" });
});

test("a build without recordings does not speak of them", () => {
  open("se_8f2a1c04Kd3xQm");
  expect(about().queryByText("Recording")).toBeNull();
});

test("a session that ended cannot be revoked again and says how it ended", () => {
  open("se_1b22f0c9Jt4uNe");
  expect(screen.queryByRole("button", { name: "Revoke session" })).toBeNull();
  expect(about().getByText("Ended")).toBeInTheDocument();
  expect(about().getAllByText(/^Revoked/).length).toBeGreaterThan(0);
});

test("a session nobody can see says so and leads back to the list", () => {
  open("tok_unknown");
  expect(screen.getByText("This session isn't here")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "See sessions" })).toHaveAttribute("href", "#/access/sessions");
});

const action = (seq: number, more: Partial<Action>): Action => ({
  id: `evt_${seq}`,
  at: 1_760_000_000 + seq,
  kind: "relay.outcome",
  outcome: "ok",
  method: "GET",
  host: "api.example.com",
  status: 200,
  attrs: { host: { host: "api.example.com" } },
  ...more,
});

test("a call someone approved says who did", async () => {
  vi.spyOn(live, "isLive").mockReturnValue(true);
  const attrs = { host: { host: "api.example.com" }, approved_by: { id: "usr_gone" }, request_id: { id: "apv_1" } };
  vi.spyOn(live.remote, "session").mockResolvedValue({ ...seed.sessions[0]!, id: "ses_1" });
  vi.spyOn(live.remote, "sessionActions").mockResolvedValue({ actions: [action(9, { attrs })], next: null });
  open("ses_1", []);
  expect(await screen.findByText(/approved by Former user/)).toBeInTheDocument();
});

test("connected, the session and its actions come from the API, page by page, with the way to Activity", async () => {
  vi.spyOn(live, "isLive").mockReturnValue(true);
  const session = { ...seed.sessions[0]!, id: "ses_old", state: "ended" as const };
  vi.spyOn(live.remote, "session").mockResolvedValue(session);
  const read = vi
    .spyOn(live.remote, "sessionActions")
    .mockResolvedValueOnce({ actions: [action(9, {})], next: "older" })
    .mockResolvedValueOnce({ actions: [action(4, { host: "old.example.com" })], next: null });
  const { user } = open("ses_old", []);
  expect(screen.getByRole("status")).toHaveTextContent("Loading session…");

  expect(await screen.findByText(/api\.example\.com/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Open in Activity" })).toHaveAttribute(
    "href",
    "#/access/activity/session/ses_old",
  );

  await user.click(screen.getByRole("button", { name: "Load older" }));
  expect(await screen.findByText(/old\.example\.com/)).toBeInTheDocument();
  expect(read).toHaveBeenLastCalledWith("ses_old", expect.anything(), "older");
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
});

test("a session the API refuses is shown as not here, not as an error", async () => {
  vi.spyOn(live, "isLive").mockReturnValue(true);
  vi.spyOn(live.remote, "session").mockRejectedValue(new Error("404"));
  open("ses_other", []);
  expect(await screen.findByText("This session isn't here")).toBeInTheDocument();
});

test("a filter that matches nothing says so, and an unrecorded session explains itself", async () => {
  vi.spyOn(live, "isLive").mockReturnValue(true);
  vi.spyOn(live.remote, "session").mockResolvedValue({ ...seed.sessions[0]!, id: "ses_quiet" });
  vi.spyOn(live.remote, "sessionActions").mockResolvedValue({ actions: [], next: null });
  const { user } = open("ses_quiet", []);
  expect(await screen.findByText("No actions recorded for this session")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Result" }));
  await user.click((await screen.findAllByRole("checkbox"))[0]!);
  expect(await screen.findByText("No action matches")).toBeInTheDocument();
});

test("each action shows how it ended and which secret it used, and a refused one stands out", async () => {
  vi.spyOn(live, "isLive").mockReturnValue(true);
  vi.spyOn(live.remote, "session").mockResolvedValue({ ...seed.sessions[0]!, id: "ses_2" });
  const secret = `secret:${seed.secrets[0]!.id}`;
  const actions = [
    action(9, { secret }),
    action(8, {
      kind: "ssh.login.denied",
      outcome: "denied",
      status: 403,
      reason: "no_grant",
      host: "db.example.com",
      port: 22,
    }),
    action(7, { kind: "relay.attempt", outcome: "pending" }),
    action(6, { kind: "agent.refused", outcome: "denied" }),
    action(5, { kind: "credential.issued" }),
  ];
  vi.spyOn(live.remote, "sessionActions").mockResolvedValue({ actions, next: null });
  open("ses_2", []);
  const lines = within(await screen.findByRole("list", { name: "What the agent did" })).getAllByRole("listitem");
  expect(lines.map((l) => l.dataset.tone)).toEqual([undefined, "danger", "warning", "danger", undefined]);
  expect(within(lines[0]!).getByText(seed.secrets[0]!.name)).toBeInTheDocument();
  expect(lines[1]).toHaveTextContent("SSH login to db.example.com:22");
  expect(lines[1]).toHaveTextContent("Denied (403): No grant");
  expect(lines[2]).toHaveTextContent("Sent, no answer recorded");
});

test("what the agent does while the page is open comes in at the top, and older actions stay", async () => {
  vi.spyOn(live, "isLive").mockReturnValue(true);
  vi.spyOn(live.remote, "session").mockResolvedValue({ ...seed.sessions[0]!, id: "ses_3" });
  const read = vi
    .spyOn(live.remote, "sessionActions")
    .mockResolvedValueOnce({ actions: [action(2, { host: "two.example" })], next: "older" })
    .mockResolvedValueOnce({ actions: [action(1, { host: "one.example" })], next: null });
  const { user } = open("ses_3", []);
  await user.click(await screen.findByRole("button", { name: "Load older" }));
  await screen.findByText(/one\.example/);
  const hosts = () => screen.getAllByText(/\.example$/).map((e) => e.textContent!.split(" ").at(-1));
  read.mockResolvedValueOnce({
    actions: [action(3, { host: "three.example" }), action(2, { host: "two.example" })],
    next: "older",
  });
  changed("sessions");
  await waitFor(() => expect(hosts()).toEqual(["three.example", "two.example", "one.example"]), { timeout: 3000 });
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
  expect(screen.getByText("Newest first")).toBeInTheDocument();
});
