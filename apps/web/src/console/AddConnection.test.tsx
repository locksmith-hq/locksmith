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
