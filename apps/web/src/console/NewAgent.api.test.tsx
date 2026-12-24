import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { NewAgent, type NewAgentDb } from "./NewAgent";
import { DAY, NOW } from "./kit";

// What the modal asks of the API, with a control plane connected.
const calls: unknown[][] = [];
let refuseGrants = false;
vi.mock("./live", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./live")>()),
  send: async (call: (r: Record<string, (...a: unknown[]) => Promise<unknown>>) => Promise<unknown>) =>
    call({
      createAgent: async (...a) => {
        calls.push(["createAgent", ...a]);
        return "lse_real_key";
      },
      giveMany: async (...a) => {
        calls.push(["giveMany", ...a]);
        if (refuseGrants) throw new Error("Only a project manager can give a whole project.");
        return { people: [], agentKeys: [], scopes: [], unchanged: 0 };
      },
    }),
}));

beforeEach(() => {
  calls.length = 0;
  refuseGrants = false;
});

const click = (name: string | RegExp, role = "button") => fireEvent.click(screen.getByRole(role, { name }));

/** Fills the details, gives the first whole project until removed, ends the agent in 30 days. */
async function makeOne() {
  const db: NewAgentDb = { agents: [], secrets: [], setAgents: vi.fn(), setSecrets: vi.fn(), say: vi.fn() };
  render(<NewAgent db={db} onClose={vi.fn()} />);
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "nightly" } });
  fireEvent.change(screen.getByLabelText("Purpose"), { target: { value: "Syncs billing" } });
  click("Next");
  click("Skip");
  fireEvent.click(screen.getAllByRole("option")[0]!);
  click("Next");
  fireEvent.click(screen.getByRole("radio", { name: "Until removed" }));
  fireEvent.click(
    within(screen.getByRole("radiogroup", { name: "Agent ends" })).getByRole("radio", { name: "30 days" }),
  );
  const ip = screen.getByLabelText("IP allow-list");
  fireEvent.change(ip, { target: { value: "203.0.113.0/24" } });
  fireEvent.keyDown(ip, { key: "Enter" });
  click("Next");
  await act(async () => click("Create agent"));
}

test("the agent goes with its end and IP allow-list, and its grant ends with it", async () => {
  await makeOne();
  const ends = NOW + 30 * DAY;
  expect(calls[0]).toEqual([
    "createAgent",
    "nightly",
    "Syncs billing",
    { expires: ends, allowedCidrs: ["203.0.113.0/24"] },
  ]);
  // Until removed is cut back to the agent's own end.
  const [kind, given] = calls[1] as [string, { expires: number | null; agents: string[] }];
  expect(kind).toBe("giveMany");
  expect(given.expires).toBe(ends);
  expect(given.agents).toEqual(["nightly"]);
  expect(screen.getByRole("group", { name: "Settings for nightly" }).textContent).toContain(
    "LOCKSMITH_ENROLLMENT_SECRET=lse_real_key",
  );
  click("With the smith CLI", "radio");
  expect((screen.getByLabelText("Access key for nightly") as HTMLInputElement).value).toBe("lse_real_key");
});

test("an agent whose access is refused still shows its key, with the reason", async () => {
  refuseGrants = true;
  await makeOne();
  expect(screen.getByText("The agent was made without its access")).toBeTruthy();
  expect(screen.getByText(/Only a project manager can give a whole project\./)).toBeTruthy();
  expect(screen.getByRole("group", { name: "Settings for nightly" }).textContent).toContain(
    "LOCKSMITH_ENROLLMENT_SECRET=lse_real_key",
  );
  click("With the smith CLI", "radio");
  expect((screen.getByLabelText("Access key for nightly") as HTMLInputElement).value).toBe("lse_real_key");
});
