import { screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { openConsole, page, pickAction } from "./test-console";

const agent = (name: RegExp) => page().getByRole("button", { name });

test("the agent list is searched, and says when nothing matches", async () => {
  const { user } = await openConsole("#/access/agents");
  await user.type(page().getByRole("textbox", { name: "Search agents" }), "review");
  expect(agent(/review-bot/)).toBeInTheDocument();
  expect(page().queryByRole("button", { name: /ci-deploy/ })).toBeNull();
  await user.type(page().getByRole("textbox", { name: "Search agents" }), "zzz");
  expect(page().getByText("No agent matches")).toBeInTheDocument();
});

test("an agent's panel shows its access by project, and revokes one secret after asking", async () => {
  const { user } = await openConsole("#/access/agents");
  await user.click(agent(/ci-deploy/));
  const panel = await screen.findByRole("dialog");
  const production = within(panel).getByRole("group", { name: "acme-api / production" });
  expect(within(production).getByText("STRIPE_SECRET_KEY")).toBeInTheDocument();

  await user.type(within(panel).getByRole("searchbox", { name: "Search this agent's secrets" }), "nothing");
  expect(panel.textContent).toContain('Nothing matches "nothing"');
  await user.click(within(panel).getByRole("button", { name: "Clear search" }));

  const row = within(panel).getAllByText("STRIPE_SECRET_KEY")[0]!.closest("li")!;
  await pickAction(user, within(row).getByRole("button", { name: /Actions/ }), "Revoke access");
  const ask = await screen.findByRole("alertdialog");
  expect(ask.textContent).toContain("Stop ci-deploy from using STRIPE_SECRET_KEY?");
  await user.click(within(ask).getByRole("button", { name: "Revoke access" }));
  await waitFor(() =>
    expect(
      within(screen.getByRole("dialog")).getByRole("group", { name: "acme-api / production" }).textContent,
    ).not.toContain("STRIPE_SECRET_KEY"),
  );
});

test("resetting a service's access key asks first, then shows how to connect it", async () => {
  const { user } = await openConsole("#/access/agents/review-bot");
  await user.click(await screen.findByRole("button", { name: "Reset access key" }));
  const ask = await screen.findByRole("alertdialog");
  expect(ask.textContent).toContain("The old key stops working right away.");
  await user.click(within(ask).getByRole("button", { name: "Reset access key" }));
  expect(await screen.findByText("Connect review-bot now")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "I have copied it" }));
  expect(screen.queryByText("Connect review-bot now")).toBeNull();
});

test("revoking a user's agent ends its sessions and keeps the agent", async () => {
  const { user } = await openConsole("#/access/agents");
  await user.click(agent(/claude-laptop/));
  await user.click(await screen.findByRole("button", { name: "Revoke authentication" }));
  const ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name: "Revoke authentication" }));
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  const row = agent(/claude-laptop/);
  expect(within(row).queryByLabelText("Has a live session")).toBeNull();
});

test("a removed agent leaves the list", async () => {
  const { user } = await openConsole("#/access/agents");
  await user.click(agent(/codex-billing/));
  await user.click(await screen.findByRole("button", { name: "Remove agent" }));
  const ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name: "Remove agent" }));
  await waitFor(() => expect(page().queryByRole("button", { name: /codex-billing/ })).toBeNull());
});

test("a blocked agent is marked until it is unblocked", async () => {
  const { user } = await openConsole("#/access/agents");
  await user.click(agent(/ci-deploy/));
  await user.click(await screen.findByRole("button", { name: /^Block/ }));
  await user.click(await screen.findByRole("menuitem", { name: "For 1 hour" }));
  const ask = screen.queryByRole("alertdialog");
  if (ask) await user.click(within(ask).getByRole("button", { name: /Block/ }));
  await waitFor(() => expect(within(screen.getByRole("dialog")).getByText("Blocked")).toBeInTheDocument());
  await user.click(within(screen.getByRole("dialog")).getAllByRole("button", { name: /Unblock/ })[0]!);
  await waitFor(() => expect(within(screen.getByRole("dialog")).queryByText("Blocked")).toBeNull());
});

test("Pause agents ends every session, and Resume lets agents back", async () => {
  const { user } = await openConsole("#/access/sessions");
  await user.click(page().getByRole("button", { name: "Pause agents" }));
  const ask = screen.queryByRole("alertdialog");
  if (ask) await user.click(within(ask).getByRole("button", { name: /Pause/ }));
  expect(await screen.findByText("Agents paused")).toBeInTheDocument();
  expect(screen.getByText("No token is issued until you resume")).toBeInTheDocument();
  await user.click(screen.getAllByRole("button", { name: "Resume agents" })[0]!);
  await waitFor(() => expect(screen.queryByText("Agents paused")).toBeNull());
});
