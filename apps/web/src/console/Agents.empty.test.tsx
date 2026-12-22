import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { Agents } from "./Console";

// Only what the Agents list reads when there is no agent.
const db = { agents: [], secrets: [], sessions: [] } as unknown as Parameters<typeof Agents>[0]["db"];

test("an empty Agents page drops the filters and offers one New agent button", async () => {
  render(<Agents db={db} />);
  expect(screen.queryByRole("textbox", { name: "Search agents" })).toBeNull();
  expect(screen.getByText("No agents yet")).toBeTruthy();
  const add = screen.getAllByRole("button", { name: /New agent/ });
  expect(add).toHaveLength(1);
  fireEvent.click(add[0]!);
  expect(await screen.findByRole("form", { name: "New agent" })).toBeTruthy();
  expect(screen.queryByText("No agents yet")).toBeNull();
});
