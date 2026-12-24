// Connect AI tools without a control plane: what each layer may do, turning a risky tool or a whole layer on and off,
// disconnecting a client, and the steps to connect a tool. The sample keeps each change for the rest of the file.
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi, onTestFinished } from "vitest";
import { Mcp } from "./platformMcp";
import { account, agents, type Agent } from "../data";
import { Gallery, integrationFor } from "./mcpConnect";
import { useClients, useTools } from "./platform-store";

let say: ReturnType<typeof vi.fn<(note: string) => void>>;
let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  say = vi.fn();
  user = userEvent.setup({ pointerEventsCheck: 0 });
});
const open = (sub?: string) => {
  cleanup();
  render(<Mcp {...(sub ? { sub } : {})} say={say} />);
};
const button = (name: string | RegExp) => screen.getByRole("button", { name });

test("the overview lists the connected tools and each layer with its state", () => {
  open();
  const layers = within(screen.getByRole("list", { name: "Where tools connect" })).getAllByRole("listitem");
  expect(layers.map((l) => l.querySelector("h3")!.textContent)).toEqual([
    "For you",
    "For coding agents",
    "On your laptop",
  ]);
  for (const l of layers) expect(within(l).getByText("On")).toBeInTheDocument();
  expect(
    within(screen.getByRole("list", { name: "Connected tools" })).getAllByRole("listitem").length,
  ).toBeLessThanOrEqual(5);
});

test("an install that does not know its gateway's address says what an admin sets, in place of the tools", () => {
  open();
  expect(screen.getByText(/An admin sets LOCKSMITH_GATEWAY_URL/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /^Cursor/ })).toBeNull();
});

test("a tool that changes things says its risk before it goes on; one that reads does not", async () => {
  open("hub");
  const revoke = () => screen.getByRole("switch", { name: "revoke_grant" });
  await user.click(revoke());
  expect(revoke()).not.toBeChecked();
  expect(screen.getByText(/cuts off an agent in the middle of a job/)).toBeInTheDocument();
  await user.click(button("Keep it off"));
  expect(revoke()).not.toBeChecked();
  await user.click(revoke());
  await user.click(button("Turn on revoke_grant"));
  expect(revoke()).toBeChecked();
  const list = () => screen.getByRole("switch", { name: "list_projects" });
  await user.click(list());
  expect(list()).not.toBeChecked();
  await user.click(list());
  expect(list()).toBeChecked();
});

test("turning a layer off disconnects its clients and keeps its tool settings", async () => {
  const mine = () => useClients.get().filter((c) => c.layer === "local").length;
  expect(mine()).toBeGreaterThan(0);
  const tools = useTools.get().filter((t) => t.layer === "local");
  open("local");
  const server = () => screen.getByRole("switch", { name: "Local MCP server" });
  await user.click(server());
  await user.click(button("Keep it on"));
  expect(mine()).toBeGreaterThan(0);
  await user.click(server());
  await user.click(button("Turn off Local MCP"));
  expect(say).toHaveBeenCalledWith("Local MCP is off");
  expect(mine()).toBe(0);
  expect(screen.getByText("The server is off, so no client can call any of these.")).toBeInTheDocument();
  expect(useTools.get().filter((t) => t.layer === "local")).toEqual(tools);
  await user.click(server());
  expect(server()).toBeChecked();
});

test("a disconnected client leaves the list, down to none", async () => {
  open("clients");
  const n = useClients.get().length;
  await user.click(screen.getAllByRole("button", { name: /^Disconnect / })[0]!);
  expect(useClients.get()).toHaveLength(n - 1);
  expect(say).toHaveBeenCalledWith(expect.stringMatching(/^Disconnected /));
  expect(screen.getByRole("status")).toHaveTextContent("has to sign in again");
  for (let i = n - 1; i > 0; i--) await user.click(screen.getAllByRole("button", { name: /^Disconnect / })[0]!);
  expect(screen.getByText("No clients connected.")).toBeInTheDocument();
  open();
  expect(screen.getByText("Nothing is connected yet.")).toBeInTheDocument();
});

test("limits and approvals say which plan has them in a build without their pages", () => {
  for (const tab of ["limits", "approvals"]) {
    open(tab);
    expect(screen.getByText(/Team|Enterprise/)).toBeInTheDocument();
  }
});

const steps = async (name: RegExp) => {
  await user.click(button(name));
  return screen.findByRole("dialog");
};

test("connecting to the gateway: a coding tool signs in as its user, agent code signs in as its agent", async () => {
  render(<Gallery where="cloud" url="https://gateway.example/mcp" />);
  const cursor = await steps(/^Cursor/);
  expect(cursor).toHaveTextContent("Sign in and choose Allow");
  expect(cursor).not.toHaveTextContent("LOCKSMITH_MCP_TOKEN");
  await user.keyboard("{Escape}");
  await user.click(screen.getByRole("radio", { name: "Agent code" }));
  expect(screen.queryByRole("button", { name: /^Cursor/ })).toBeNull();
  await user.click(screen.getAllByRole("listitem")[0]!.querySelector("button")!);
  const code = await screen.findByRole("dialog");
  expect(code).toHaveTextContent("Create the agent");
  expect(within(code).getByRole("link", { name: "Agents" })).toHaveAttribute("href", "#/access/agents");
  expect(code).toHaveTextContent("LOCKSMITH_AGENT_ID");
  expect(code).toHaveTextContent("LOCKSMITH_ENROLLMENT_SECRET");
  expect(code).toHaveTextContent("/v1/oauth");
  expect(code).toHaveTextContent("https://gateway.example/mcp");
});

test("the steps say when the user has allowed this tool, and not another one", async () => {
  const [mine] = agents.filter((a) => a.profile?.type === "person");
  const me = "me@acme.example";
  account.email = me;
  onTestFinished(() => void delete account.email);
  const at = (list: Agent[]) => <Gallery where="cloud" url="https://gateway.example/mcp" agents={list} />;
  const joins = (name: string, email: string, product = "Cursor"): Agent => ({
    ...mine!,
    name,
    profile: { ...mine!.profile!, product, person: { user_id: "u", email } },
  });
  const { rerender } = render(at(agents));
  const panel = await steps(/^Cursor/);
  expect(within(panel).getByRole("status")).toHaveTextContent("Waiting for Cursor to sign in");
  const other = joins("their-cursor", "someone@else.example");
  rerender(at([...agents, other]));
  expect(within(panel).getByRole("status")).toHaveTextContent("Waiting");
  const codex = joins("my-codex", me, "OpenAI Codex");
  rerender(at([...agents, other, codex]));
  expect(within(panel).getByRole("status")).toHaveTextContent("Waiting");
  rerender(at([...agents, other, codex, joins("my-cursor", me)]));
  expect(within(panel).getByRole("status")).toHaveTextContent("Allowed. It is my-cursor under Agents.");
});

test("connecting on the laptop runs the smith command and needs the desktop app", async () => {
  render(<Gallery where="local" url="smith mcp" />);
  const codex = await steps(/^Codex/);
  expect(codex).toHaveTextContent("Keep the desktop app open");
  expect(codex).toHaveTextContent(/smith/);
  const more = within(codex).queryByRole("button", { name: /Other ways to add it/ });
  if (more) {
    await user.click(more);
    expect(codex.querySelectorAll(".mc-way").length).toBeGreaterThan(0);
  }
});

test("a client is matched to its logo by the name it reports", () => {
  expect(integrationFor("Claude Code")).toBe("claude-code");
  expect(integrationFor("Something new")).toBe("other");
});
