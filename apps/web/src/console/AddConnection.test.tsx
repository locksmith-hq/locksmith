import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AddConnection } from "./AddConnection";
import { sampleProviders } from "./sampleProviders";

const open = (onConnect = vi.fn(async () => {})) =>
  render(
    <AddConnection providers={sampleProviders} projects={["acme-api"]} onClose={() => {}} onConnect={onConnect} />,
  );

it("lists built and planned systems, and searches them", () => {
  open();
  expect(screen.getByRole("button", { name: /Vercel/ })).toBeTruthy();
  expect(screen.getByRole("button", { name: /Netlify.*Soon/ })).toBeTruthy();
  fireEvent.change(screen.getByRole("textbox", { name: "Search systems" }), { target: { value: "gitl" } });
  expect(screen.queryByRole("button", { name: /Vercel/ })).toBeNull();
  expect(screen.getByRole("button", { name: /GitLab/ })).toBeTruthy();
});

it("opens a dialog with the company's own fields", () => {
  open();
  fireEvent.click(screen.getByRole("button", { name: /Vercel/ }));
  expect(screen.getByRole("dialog", { name: /Connect Vercel/ })).toBeTruthy();
  expect(screen.getByLabelText("Team ID")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
});

it("says a planned system is not available yet", () => {
  open();
  fireEvent.click(screen.getByRole("button", { name: /Netlify/ }));
  expect(screen.getByText(/Syncing to Netlify is not available yet/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Connect" })).toBeNull();
});

it("asks for the target the sign-in is checked on and sends it", async () => {
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(screen.getByRole("button", { name: /Bitbucket/ }));
  fireEvent.change(screen.getByLabelText("Workspace"), { target: { value: "acme" } });
  fireEvent.change(screen.getByLabelText("Repository"), { target: { value: "web" } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect Bitbucket/ }));
  expect(screen.getByRole("button", { name: "Checking…" })).toBeTruthy();
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: { check_scope?: Record<string, string> } }];
  expect(draft.body.check_scope).toEqual({ workspace: "acme", repo_slug: "web" });
});

it("shows the check's answer when the sign-in is refused", async () => {
  const onConnect = vi.fn(async () => {
    throw new Error("CircleCI refused the sign-in");
  });
  open(onConnect);
  fireEvent.click(screen.getByRole("button", { name: /CircleCI/ }));
  fireEvent.submit(screen.getByRole("form", { name: /Connect CircleCI/ }));
  expect(await screen.findByText("CircleCI refused the sign-in")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
});
