import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { pages } from "./broker";

// The pages share one store, as they do in the console, so each test acts on its own resource, account or session.
const open = (page: string, sub?: string) => {
  const Page = pages[`broker/${page}`]!;
  const say = vi.fn();
  render(<Page sub={sub} say={say} />);
  return { say, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};
type User = ReturnType<typeof userEvent.setup>;

const rowOf = (text: RegExp) => screen.getAllByRole("row").find((r) => text.test(r.textContent!));
async function choose(user: User, field: HTMLElement, option: string | RegExp) {
  await user.click(field);
  await user.click(await screen.findByRole("option", { name: option }));
}

afterEach(() => vi.restoreAllMocks());

test("approving a request opens the session it asked for, recorded with who approved it", async () => {
  const { user, say } = open("sessions");
  await user.click(screen.getByRole("button", { name: "Approve Ravi Menon's request" }));
  expect(say).toHaveBeenCalledWith("Approved. Ravi Menon can now connect to web-1.internal.acme.example.");
  expect(screen.queryByRole("button", { name: "Approve Ravi Menon's request" })).toBeNull();
  expect(
    screen.getByRole("button", { name: "Terminate Ravi Menon on web-1.internal.acme.example" }),
  ).toBeInTheDocument();
});

test("a declined request opens nothing and can be cleared", async () => {
  const { user, say } = open("sessions");
  await user.click(screen.getByRole("button", { name: "Decline Lea Fischer's request" }));
  expect(say).toHaveBeenCalledWith("Declined Lea Fischer's request");
  expect(screen.getByText("Declined by Tomer Levy")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Terminate Lea Fischer/ })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Clear Lea Fischer's declined request" }));
  expect(screen.queryByText("Declined by Tomer Levy")).toBeNull();
});

test("a session on production waits for a second user; one on staging opens at once", async () => {
  const { user, say } = open("sessions");
  await user.click(screen.getByRole("button", { name: "Start a session" }));
  const form = await screen.findByRole("form", { name: "Start a session" });
  expect(form.textContent).toContain("nothing connects until a second user approves");
  await user.type(within(form).getByLabelText("Reason"), "Check a payout");
  await user.click(within(form).getByRole("button", { name: "Ask for approval" }));
  expect(say).toHaveBeenCalledWith("Asked for approval to use admin@billing-db");
  await user.click(await screen.findByRole("button", { name: "See the request" }));
  expect(screen.getByRole("button", { name: "Approve Tomer Levy's request" })).toHaveTextContent(
    "Approve as Dana Okafor",
  );

  await user.click(screen.getByRole("button", { name: "Start a session" }));
  const again = await screen.findByRole("form", { name: "Start a session" });
  const [who, resource] = within(again).getAllByRole("combobox");
  await choose(user, who!, "Lea Fischer");
  await choose(user, resource!, "analytics-mysql");
  await user.type(within(again).getByLabelText("Reason"), "Weekly numbers");
  await user.click(within(again).getByRole("button", { name: "Start session" }));
  expect(say).toHaveBeenCalledWith("Session opened on analytics-mysql");
  expect(await screen.findByText("smith connect analytics-mysql --as report")).toBeInTheDocument();
});

test("no session starts on a resource that cannot be reached, or with no account on it", async () => {
  const { user } = open("sessions");
  await user.click(screen.getByRole("button", { name: "Start a session" }));
  const form = await screen.findByRole("form", { name: "Start a session" });
  const [who, resource] = within(form).getAllByRole("combobox");
  await choose(user, resource!, "staging-db");
  expect(form.textContent).toContain("staging-db cannot be reached right now");
  expect(within(form).getByRole("button", { name: /Start session|Ask for approval/ })).toBeDisabled();
  await choose(user, who!, "Agent: ci-deploy");
  await choose(user, resource!, "billing-db");
  expect(form.textContent).toContain("Agent: ci-deploy has no account on billing-db.");
  expect(within(form).getByRole("button", { name: /Start session|Ask for approval/ })).toBeDisabled();
});

test("terminating a live session closes its transcript with who did it", async () => {
  const { user, say } = open("sessions", "ses_8e4");
  expect(screen.getByText("Transcript so far")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Terminate session" }));
  expect(say).toHaveBeenCalledWith("Ended Agent: claude-laptop's session on orders-db");
  expect(screen.getByText("Session terminated by Tomer Levy")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Open recording" })).toHaveAttribute(
    "href",
    "#/app/broker/recordings/ses_8e4",
  );
});

test("the session list ends one from its row, and shows only the ended ones when asked", async () => {
  const { user, say } = open("sessions");
  await user.click(screen.getByRole("button", { name: "Terminate Agent: ci-deploy on web-1.internal.acme.example" }));
  await waitFor(() =>
    expect(say).toHaveBeenCalledWith("Ended Agent: ci-deploy's session on web-1.internal.acme.example"),
  );
  await user.click(screen.getByRole("radio", { name: /^Ended/ }));
  expect(screen.queryByRole("button", { name: /^Terminate/ })).toBeNull();
  expect(screen.getByRole("link", { name: "Open recording of ses_8e9" })).toBeInTheDocument();
});

test("a session or a recording that is not there says so", () => {
  open("sessions", "ses_none");
  expect(screen.getByText(/No session called “ses_none”/)).toBeInTheDocument();
  open("recordings", "ses_none");
  expect(screen.getByText(/No recording called “ses_none”/)).toBeInTheDocument();
});

test("a recording is searched, marks risky lines, and downloads as text", async () => {
  let saved: Blob | undefined;
  URL.createObjectURL = vi.fn((b: Blob) => ((saved = b), "blob:x")) as typeof URL.createObjectURL;
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const { user, say } = open("recordings", "ses_8b6");
  expect(screen.getByText(/Blocked: never ran. It contains “TRUNCATE”/)).toBeInTheDocument();
  expect(screen.getByText(/DROP deletes a whole table/)).toBeInTheDocument();
  await user.type(screen.getByRole("searchbox", { name: "Search this transcript" }), "commit");
  expect(screen.getByText("1 of 7 lines")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Download transcript" }));
  expect(say).toHaveBeenCalledWith("Downloaded ses_8b6-orders-db.txt");
  const text = await saved!.text();
  expect(text).toContain("Recording ses_8b6: Agent: ci-deploy as migrate on orders-db");
  expect(text).toContain("! Blocked: never ran.");
  await user.clear(screen.getByRole("searchbox", { name: "Search this transcript" }));
});

test("the flagged filter leaves out recordings with nothing risky in them", async () => {
  const { user } = open("recordings");
  const list = () => within(screen.getByRole("list", { name: "Recordings" })).getAllByRole("listitem").length;
  const all = list();
  await user.click(screen.getByRole("radio", { name: /^Flagged/ }));
  expect(list()).toBeLessThan(all);
  await user.click(screen.getByRole("radio", { name: /^All/ }));
  expect(list()).toBe(all);
});

test("a resource takes a name of its own, and removing it takes its accounts and sessions", async () => {
  const { user, say } = open("resources");
  await user.click(screen.getByRole("button", { name: "Add resource" }));
  const form = await screen.findByRole("form", { name: "Add resource" });
  await user.type(within(form).getByLabelText("Name"), "Billing-DB");
  await user.type(within(form).getByLabelText("Where it is"), "Staging · eu");
  await user.click(within(form).getByRole("button", { name: "Add resource" }));
  expect(within(form).getByRole("alert")).toHaveTextContent("There is already a resource called billing-db.");
  await user.clear(within(form).getByLabelText("Name"));
  await user.type(within(form).getByLabelText("Name"), "Reports-DB");
  await user.click(within(form).getByRole("button", { name: "Add resource" }));
  expect(say).toHaveBeenCalledWith("Added reports-db");
  expect(rowOf(/reports-db/)).toBeTruthy();

  await user.click(within(rowOf(/^prod-eks/)!).getByRole("button", { name: /Actions/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }));
  const ask = await screen.findByRole("alertdialog");
  expect(ask.textContent).toContain("deletes 1 account from the broker");
  await user.click(within(ask).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(rowOf(/^prod-eks/)).toBeUndefined());
  await user.click(screen.getByRole("radio", { name: /^Kubernetes/ }));
  expect(screen.getByText("No Kubernetes resources.")).toBeInTheDocument();
});

test("taking someone off an account ends their live session on it", async () => {
  const { user, say } = open("accounts");
  await user.click(screen.getByRole("button", { name: "Change access for readonly@billing-db" }));
  const form = await screen.findByRole("form", { name: "Change access for readonly@billing-db" });
  await user.click(within(form).getByRole("checkbox", { name: "Agent: codex-billing" }));
  expect(within(form).getByRole("status")).toHaveTextContent("Saving ends 1 live session: Agent: codex-billing.");
  await user.click(within(form).getByRole("button", { name: "Save" }));
  expect(say).toHaveBeenCalledWith("Saved. Ended 1 session for users who lost access.");
  expect(screen.getByRole("list", { name: "Who may use readonly@billing-db" })).not.toHaveTextContent("codex-billing");
});

test("an account is added once per resource, and removed after a confirmation", async () => {
  const { user, say } = open("accounts");
  await user.click(screen.getByRole("button", { name: "Add account" }));
  const form = await screen.findByRole("form", { name: "Add account" });
  await user.type(within(form).getByLabelText("Name"), "readonly");
  await user.click(within(form).getByRole("button", { name: "Add account" }));
  expect(within(form).getByRole("alert")).toHaveTextContent("billing-db already has an account called readonly.");
  await user.clear(within(form).getByLabelText("Name"));
  await user.type(within(form).getByLabelText("Name"), "Auditor");
  await user.click(within(form).getByRole("checkbox", { name: "Group: Platform" }));
  await user.click(within(form).getByRole("button", { name: "Add account" }));
  expect(say).toHaveBeenCalledWith("Added auditor on billing-db");
  expect(screen.getByRole("list", { name: "Who may use auditor@billing-db" })).toHaveTextContent("Group: Platform");

  await user.click(screen.getByRole("button", { name: "Change access for auditor@billing-db" }));
  await user.click(await screen.findByRole("button", { name: "Remove account" }));
  const ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name: "Remove account" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed auditor@billing-db"));
  expect(screen.queryByRole("list", { name: "Who may use auditor@billing-db" })).toBeNull();
});

test("a shorter limit warns about the sessions it ends, and ends them on save", async () => {
  const { user, say } = open("settings");
  await choose(user, screen.getByRole("combobox", { name: "Longest session" }), "1 hour");
  expect(screen.getByText(/Saving this ends 1 live session that already ran longer: Dana Okafor/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  expect(say).toHaveBeenCalledWith("Settings saved. Ended 1 session past the new limit.");
  expect(screen.queryByText("You have unsaved changes.")).toBeNull();
});

test("a command is blocked once, and Discard brings the saved list back", async () => {
  const { user } = open("settings");
  const field = screen.getByRole("textbox", { name: "Command to block" });
  await user.type(field, "chmod 777{Enter}");
  await user.type(field, "chmod 777{Enter}");
  expect(screen.getAllByText("chmod 777")).toHaveLength(1);
  await user.click(screen.getByRole("button", { name: "Stop blocking shutdown" }));
  await user.click(screen.getByRole("button", { name: "Discard" }));
  expect(screen.queryByText("chmod 777")).toBeNull();
  expect(screen.getByText("shutdown")).toBeInTheDocument();
});
