import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { Agents } from "./Console";
import * as seed from "./data";

type Db = Parameters<typeof Agents>[0]["db"];

// The sample agents, with the writes the side panel can make recorded instead of applied.
function sampleDb() {
  const setAgents = vi.fn();
  const say = vi.fn();
  const db = new Proxy(
    { agents: seed.agents, secrets: seed.secrets, sessions: seed.sessions, setAgents, say, block: vi.fn() },
    { get: (t, k) => (k in t ? t[k as keyof typeof t] : (seed as Record<string | symbol, unknown>)[k]) },
  ) as unknown as Db;
  return { db, setAgents, say };
}

afterEach(() => {
  location.hash = "";
});

test("Remove agent asks first: Cancel keeps the agent, Remove agent deletes it", () => {
  const name = seed.agents[0]!.name;
  location.hash = `#/access/agents/${encodeURIComponent(name)}`;
  const { db, setAgents, say } = sampleDb();
  render(<Agents db={db} />);

  fireEvent.click(screen.getByRole("button", { name: "Remove agent" }));
  const dialog = screen.getByRole("alertdialog");
  expect(dialog.textContent).toContain("revokes all its grants");
  expect(setAgents).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(setAgents).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole("button", { name: "Remove agent" }));
  const confirm = screen.getAllByRole("button", { name: "Remove agent" }).at(-1)!;
  fireEvent.click(confirm);
  expect(setAgents).toHaveBeenCalledTimes(1);
  expect(say).toHaveBeenCalledWith(`Removed ${name}`);
});
