import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { Sessions, type SessionsDb } from "./Sessions";
import type { Session } from "./data";

const now = Math.floor(Date.now() / 1000);
const held: Session = {
  id: "s1",
  agent: "ci-bot",
  project: "",
  env: "",
  secrets: [],
  started: now - 60,
  expires: now + 600,
  state: "blocked",
};

test("a session held by a block is not listed as ended and can still be revoked", () => {
  const revoke = vi.fn();
  const db: SessionsDb = { sessions: [held], agents: [], paused: false, revoke, pause: vi.fn(), resume: vi.fn() };
  render(<Sessions db={db} />);
  expect(screen.getByText(/0 live · 1 blocked/)).toBeTruthy();
  expect(screen.queryByText(/1 ended/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Revoke session" }));
  fireEvent.click(screen.getAllByRole("button", { name: /^Revoke/ }).at(-1)!);
  expect(revoke).toHaveBeenCalledWith(["s1"]);
});
