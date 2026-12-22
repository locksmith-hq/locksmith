import { render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const auditPage = vi.hoisted(() => vi.fn());
vi.mock("./live", async (original) => ({
  ...(await original<typeof import("./live")>()),
  isLive: () => true,
  remote: { auditPage, agentRefs: (names: string[]) => names.map((n) => `agent:${n}-id`) },
}));

const { Dashboard } = await import("./Dashboard");
const page = (ownAgents?: string[]) => (
  <Dashboard
    sessions={[]}
    secrets={[]}
    agents={[]}
    members={[]}
    paused={false}
    now={1_800_000_000}
    ownAgents={ownAgents}
  />
);
const tile = () => screen.getByText("Blocked key uses").closest('[data-slot="stat"]')!.textContent;

test("the blocked count shows no number until it is read, and says so when it cannot be", async () => {
  let fail: (e: Error) => void = () => {};
  auditPage.mockReturnValueOnce(new Promise((_, no) => (fail = no)));
  render(page());
  expect(tile()).toContain("…");
  expect(tile()).not.toContain("0");
  fail(new Error("offline"));
  expect(await screen.findAllByText(/could not be read/)).toHaveLength(2);
});

test("a member's Home counts only their own agents' blocked calls", async () => {
  auditPage.mockResolvedValueOnce({ events: [{ at: 1_799_999_000, outcome: "denied" }], next: null });
  render(page(["dana-claude"]));
  expect(await screen.findByText("1")).toBeTruthy();
  expect(tile()).toContain("by your agents this week");
  expect(auditPage).toHaveBeenLastCalledWith(expect.objectContaining({ actor: ["agent:dana-claude-id"] }), null);
});
