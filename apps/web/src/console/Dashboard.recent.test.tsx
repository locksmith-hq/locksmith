import { render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const auditPage = vi.hoisted(() => vi.fn());
vi.mock("./live", async (original) => ({
  ...(await original<typeof import("./live")>()),
  isLive: () => true,
  remote: { auditPage, agentRefs: (names: string[]) => names.map((n) => `agent:${n}-id`) },
}));

const { Dashboard, flowsOf } = await import("./Dashboard");
const noCalls = () => Promise.resolve({ events: [], next: null });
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
  auditPage.mockImplementation(({ kind }) => (kind ? noCalls() : new Promise((_, no) => (fail = no))));
  render(page());
  expect(tile()).toContain("…");
  expect(tile()).not.toContain("0");
  fail(new Error("offline"));
  expect(await screen.findAllByText(/could not be read/)).toHaveLength(2);
});

test("a member's Home counts only their own agents' blocked calls", async () => {
  auditPage.mockImplementation(({ kind }) =>
    kind ? noCalls() : Promise.resolve({ events: [{ at: 1_799_999_000, outcome: "denied" }], next: null }),
  );
  render(page(["dana-claude"]));
  expect(await screen.findByText("1")).toBeTruthy();
  expect(tile()).toContain("by your agents this week");
  expect(auditPage).toHaveBeenCalledWith(
    expect.objectContaining({ result: ["failed"], actor: ["agent:dana-claude-id"] }),
    null,
  );
});

test("the map counts each agent's calls by host, asks for sent calls only, and says when it holds only the latest", async () => {
  const call = (host?: string) => ({ actor: "ci", target: "", outcome: "pending" as const, ...(host && { host }) });
  // A refused call names no host, so it is on no line.
  expect(flowsOf([call("api.a.example"), call("api.b.example"), call("api.b.example"), call()], [])).toMatchObject([
    { agent: "ci", host: "api.b.example", calls: 2 },
    { agent: "ci", host: "api.a.example", calls: 1 },
  ]);
  auditPage.mockImplementation(({ kind }) =>
    kind ? Promise.resolve({ events: [call("api.a.example")], next: "more" }) : noCalls(),
  );
  render(page(["dana-claude"]));
  expect(await screen.findByText("latest 1 call")).toBeTruthy();
  expect(auditPage).toHaveBeenCalledWith(
    expect.objectContaining({ kind: ["relay.attempt", "git.fetch", "git.push"], actor: ["agent:dana-claude-id"] }),
    null,
  );
});
