import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";

// `write` stands in for the API: `answer` is what the call resolves to, `refuse` makes it fail.
const calls: string[] = [];
let refuse = false;
vi.mock("../live", () => ({
  isLive: () => true,
  write: (call: (r: unknown) => Promise<unknown>, local: (x?: unknown) => void, fail: (m: string) => void) => {
    const r = {
      blockAgent: (name: string, end: unknown) => (calls.push(`block ${name} ${JSON.stringify(end)}`), null),
      unblockAgent: (name: string) => (calls.push(`unblock ${name}`), null),
    };
    void call(r as never);
    if (refuse) fail("refused");
    else local({ blocked: true, until: null });
  },
}));

const { AgentTable } = await import("./platformMcp");
const { agents } = await import("../data");
const { blockOf } = await import("../AgentBlock");

beforeEach(() => {
  calls.length = 0;
  refuse = false;
  for (const a of agents) {
    a.block = null;
    if (a.profile) a.profile = { ...a.profile, block: null };
  }
});

test("turning an agent off blocks it until unblocked, and on again lifts the block", () => {
  const a = agents[0]!;
  render(<AgentTable />);
  const sw = screen.getByRole("switch", { name: `${a.name} may connect` });
  expect(sw.getAttribute("aria-checked")).toBe("true");
  fireEvent.click(sw);
  expect(calls).toEqual([`block ${a.name} {"duration":"indefinite"}`]);
  expect(sw.getAttribute("aria-checked")).toBe("false");
  expect(blockOf(a)).toEqual({ until: null });
  fireEvent.click(sw);
  expect(calls[1]).toBe(`unblock ${a.name}`);
  expect(sw.getAttribute("aria-checked")).toBe("true");
});

test("a refused block leaves the agent shown as allowed", () => {
  refuse = true;
  const a = agents[0]!;
  render(<AgentTable />);
  const sw = screen.getByRole("switch", { name: `${a.name} may connect` });
  fireEvent.click(sw);
  expect(sw.getAttribute("aria-checked")).toBe("true");
  expect(blockOf(a)).toBeNull();
});

test("an agent already blocked shows as not allowed", () => {
  const a = agents[0]!;
  if (a.profile) a.profile = { ...a.profile, block: { until: "2099-01-01T00:00:00Z" } };
  else a.block = { until: "2099-01-01T00:00:00Z" };
  render(<AgentTable />);
  expect(screen.getByRole("switch", { name: `${a.name} may connect` }).getAttribute("aria-checked")).toBe("false");
});
