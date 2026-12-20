import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { WorkspaceHold } from "@locksmith/control-plane-client";
import { HoldsCard } from "./HoldsCard";

const held: WorkspaceHold = {
  key: "admin.hold",
  stops: ["changes"],
  reason: "Audit in progress",
  placed_at: "2026-12-19T09:00:00Z",
  placed_by: "user",
};

test("a cancelled edit never comes back: Change hold opens on the hold in force", () => {
  render(<HoldsCard holds={[held]} setHolds={vi.fn()} canManage say={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Change hold" }));
  const reason = () => screen.getByPlaceholderText("Reason for the hold") as HTMLInputElement;
  fireEvent.change(reason(), { target: { value: "Something else" } });
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  fireEvent.click(screen.getByRole("button", { name: "Change hold" }));
  expect(reason().value).toBe("Audit in progress");
});

test("placing a hold from the modal saves its stops and reason", async () => {
  const setHolds = vi.fn();
  const say = vi.fn();
  render(<HoldsCard holds={[]} setHolds={setHolds} canManage say={say} />);
  fireEvent.click(screen.getByRole("button", { name: "Place a hold" }));
  const place = screen.getByRole("button", { name: "Place hold" }) as HTMLButtonElement;
  expect(place.disabled).toBe(true);
  fireEvent.change(screen.getByPlaceholderText("Reason for the hold"), { target: { value: "  Incident review  " } });
  fireEvent.click(place);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Hold placed"));
  const saved = setHolds.mock.calls[0]![0] as WorkspaceHold[];
  expect(saved).toHaveLength(1);
  expect(saved[0]).toMatchObject({ key: "admin.hold", stops: ["changes"], reason: "Incident review" });
});

test("agents are stopped from Pause all agents, so a new hold offers only changes and relayed requests", () => {
  render(<HoldsCard holds={[]} setHolds={vi.fn()} canManage say={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Place a hold" }));
  expect(screen.queryByText("Agents")).toBeNull();
  expect(screen.getByText("Changes")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Pause all agents" }).getAttribute("href")).toBe("#/access/settings");
});

test("a hold placed earlier that stops agents keeps that choice, so it can be taken off", () => {
  render(<HoldsCard holds={[{ ...held, stops: ["agents"] }]} setHolds={vi.fn()} canManage say={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Change hold" }));
  expect(screen.getAllByText("Agents").length).toBeGreaterThan(0);
});
