import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { Agent } from "../data";

vi.mock("../live", () => ({ isLive: () => true, write: vi.fn() }));

const { AgentControl, AgentTable } = await import("./platformMcp");

const agent = (block: Agent["block"]): Agent => ({
  name: "ci",
  description: "",
  icon: "s_claude",
  machine: "",
  enrolled: 0,
  lastSeen: 0,
  block,
});
const show = (a: Agent) => {
  const control = { list: [a], block: vi.fn(), unblock: vi.fn() };
  render(
    <AgentControl.Provider value={control}>
      <AgentTable />
    </AgentControl.Provider>,
  );
  return { control, sw: screen.getByRole("switch", { name: "ci may connect" }) };
};

test("turning an agent off asks first, then blocks it through the console until unblocked", async () => {
  const { control, sw } = show(agent(null));
  expect(sw.getAttribute("aria-checked")).toBe("true");
  fireEvent.click(sw);
  expect(control.block).not.toHaveBeenCalled();
  fireEvent.click(await screen.findByRole("button", { name: "Block agent" }));
  expect(control.block).toHaveBeenCalledWith("ci", { duration: "indefinite" });
});

test("cancelling leaves the agent allowed", async () => {
  const { control, sw } = show(agent(null));
  fireEvent.click(sw);
  fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
  expect(control.block).not.toHaveBeenCalled();
});

test("lifting a timed block asks first; a block until unblocked lifts at once", async () => {
  const timed = show(agent({ until: "2099-01-01T00:00:00Z" }));
  expect(timed.sw.getAttribute("aria-checked")).toBe("false");
  fireEvent.click(timed.sw);
  expect(timed.control.unblock).not.toHaveBeenCalled();
  expect(await screen.findByText(/^Lift the block on ci until/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Unblock agent" }));
  expect(timed.control.unblock).toHaveBeenCalledWith("ci");
});

test("a block until unblocked lifts without asking", () => {
  const { control, sw } = show(agent({ until: null }));
  fireEvent.click(sw);
  expect(control.unblock).toHaveBeenCalledWith("ci");
});
