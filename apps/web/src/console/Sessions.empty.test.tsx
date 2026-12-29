import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { Sessions, type SessionsDb } from "./Sessions";
import type { Session } from "./data";
import { setPermissions } from "./permissions";

const db = (over: Partial<SessionsDb> = {}): SessionsDb => ({
  sessions: [],
  agents: [],
  paused: false,
  revoke: vi.fn(),
  pause: vi.fn(),
  resume: vi.fn(),
  ...over,
});

test("an empty Sessions page drops bulk actions and filters and offers one way to connect", () => {
  render(<Sessions db={db()} />);
  expect(screen.queryByRole("button", { name: "Revoke all" })).toBeNull();
  expect(screen.queryByRole("button", { name: /Pause agents/ })).toBeNull();
  expect(screen.queryByRole("textbox", { name: "Search sessions" })).toBeNull();
  expect(screen.getByRole("link", { name: "Connect an AI tool" }).getAttribute("href")).toBe("#/mcp");
});

test("an empty, paused Sessions page offers only Resume agents", () => {
  const d = db({ paused: true });
  render(<Sessions db={d} />);
  const resume = screen.getAllByRole("button", { name: /Resume agents/ });
  expect(resume).toHaveLength(1);
  expect(screen.queryByRole("link", { name: "Connect an AI tool" })).toBeNull();
  resume[0]!.click();
  expect(d.resume).toHaveBeenCalled();
});

test("filters picked before the list emptied are still shown when sessions come back", () => {
  const now = Math.floor(Date.now() / 1000);
  const one: Session = {
    id: "s1",
    agent: "ci-bot",
    project: "",
    env: "",
    secrets: [],
    started: now - 60,
    lastSeen: now - 30,
    state: "active",
  };
  const { rerender } = render(<Sessions db={db({ sessions: [one] })} />);
  fireEvent.click(screen.getByRole("button", { name: /^Filter/ }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Ended" }));
  expect(screen.getByRole("button", { name: "Clear filters" })).toBeTruthy();
  rerender(<Sessions db={db()} />);
  expect(screen.queryByRole("button", { name: "Clear filters" })).toBeNull();
  rerender(<Sessions db={db({ sessions: [one] })} />);
  expect(screen.getByRole("button", { name: "Clear filters" })).toBeTruthy();
});

test("only someone who sees everybody's sessions can filter them by user", () => {
  const now = Math.floor(Date.now() / 1000);
  const one: Session = {
    id: "s1",
    agent: "ci-bot",
    project: "",
    env: "",
    secrets: [],
    started: now - 60,
    lastSeen: now - 30,
    state: "active",
  };
  const users = (keys: string[]) => {
    setPermissions(keys);
    const { unmount } = render(<Sessions db={db({ sessions: [one] })} />);
    fireEvent.click(screen.getByRole("button", { name: /^Filter/ }));
    const shown = [screen.queryByText("User"), screen.queryByText("Status")].map(Boolean);
    unmount();
    return shown;
  };
  try {
    expect(users(["agents.view"])).toEqual([true, true]);
    expect(users([])).toEqual([false, true]);
  } finally {
    setPermissions(null);
  }
});

test("a session is found by its conversation, and a live one says when it was last used", () => {
  const now = Math.floor(Date.now() / 1000);
  const of = (id: string, conversation: string | null): Session => ({
    id,
    agent: `bot-${id}`,
    project: "",
    env: "",
    secrets: [],
    started: now - 600,
    lastSeen: now - 120,
    state: "active",
    conversation,
  });
  render(<Sessions db={db({ sessions: [of("s1", "019a7c31-5be2"), of("s2", null)] })} />);
  expect(screen.getAllByTitle("Last call")[0]).toHaveTextContent(/ago/);
  fireEvent.change(screen.getByRole("textbox", { name: "Search sessions" }), { target: { value: "7c31-5b" } });
  expect(screen.getAllByText("bot-s1").length).toBeGreaterThan(0);
  expect(screen.queryByText("bot-s2")).toBeNull();
  expect(screen.getByText("019a7c31-5be2")).toBeInTheDocument();
});
