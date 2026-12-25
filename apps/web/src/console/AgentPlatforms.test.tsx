import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { AgentPlatforms } from "./AgentPlatforms";

test("a platform is added with its default access, then removed after a question", async () => {
  const user = userEvent.setup({ pointerEventsCheck: 0 });
  const say = vi.fn();
  render(<AgentPlatforms say={say} />);
  await user.click(screen.getByRole("button", { name: "Add platform" }));
  const form = await screen.findByRole("form", { name: "Add platform" });
  const press = (name: string) => user.click(within(form).getByRole("button", { name }));

  await user.type(within(form).getByLabelText("Name"), "Claude agents");
  await user.type(within(form).getByLabelText("Issuer URL"), "http://identity.anthropic.com");
  await press("Next");
  expect(await within(form).findByText("The issuer URL must start with https://")).toBeInTheDocument();
  await user.clear(within(form).getByLabelText("Issuer URL"));
  await user.type(within(form).getByLabelText("Issuer URL"), "https://identity.anthropic.com/issuers/acme");
  await press("Next");

  // Picking the whole project takes the place of its environments.
  const search = within(form).getByPlaceholderText("Search projects and environments");
  await user.type(search, "acme-api staging");
  await user.click(within(form).getAllByRole("option")[0]!);
  const chosen = () => within(within(form).getByRole("list", { name: "Chosen projects and environments" }));
  expect(chosen().getAllByRole("listitem")).toHaveLength(1);
  await user.clear(search);
  await user.type(search, "acme-api every environment");
  await user.click(within(form).getAllByRole("option")[0]!);
  expect(chosen().getAllByRole("listitem")).toHaveLength(1);
  await press("Add platform");

  expect(say).toHaveBeenLastCalledWith("Added Claude agents");
  const row = (await screen.findAllByRole("row")).find((r) => r.textContent!.includes("Claude agents"))!;
  expect(row).toHaveTextContent("All of acme-api");
  expect(row).toHaveTextContent("Production");
  expect(row).toHaveTextContent("Not yet");

  await user.click(within(row).getByRole("button", { name: /Claude agents/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }));
  const ask = await screen.findByRole("alertdialog", { name: "Remove Claude agents?" });
  expect(ask).toHaveTextContent("The agents it already created stay");
  await user.click(within(ask).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(screen.getByText("No agent platforms yet")).toBeInTheDocument());
});

test("Claude Tag is added with the organization, and the page then shows what to enter there", async () => {
  const user = userEvent.setup({ pointerEventsCheck: 0 });
  render(<AgentPlatforms say={vi.fn()} />);
  await user.click(screen.getByRole("button", { name: "Add platform" }));
  const form = await screen.findByRole("form", { name: "Add platform" });
  const press = (name: string) => user.click(within(form).getByRole("button", { name }));

  expect(within(form).queryByLabelText(/Organization ID/)).not.toBeInTheDocument();
  await user.type(within(form).getByLabelText("Name"), "Claude Tag");
  await user.type(within(form).getByLabelText("Issuer URL"), "https://identity.anthropic.com/agents");
  await press("Next");
  expect(await within(form).findByText("Paste your organization ID from the platform")).toBeInTheDocument();
  await user.type(within(form).getByLabelText("Organization ID"), "org_acme");
  await press("Next");
  await press("Add platform");

  const row = (await screen.findAllByRole("row")).find((r) => r.textContent!.includes("Claude Tag"))!;
  expect(row).toHaveTextContent("org_acme");
  expect(screen.getByText("https://gateway.example.com/v1/oauth/token")).toBeInTheDocument();
  expect(screen.getByText("https://gateway.example.com/v1/oauth/org_sample")).toBeInTheDocument();
});
