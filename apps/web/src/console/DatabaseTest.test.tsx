// @vitest-environment jsdom
// What a user reads when a saved database's user is tested.
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { DatabaseAccount } from "@locksmith/control-plane-client";
import { afterEach, expect, test, vi } from "vitest";

const fake = vi.hoisted(() => ({ testDatabase: vi.fn() }));
vi.mock("./live", async (load) => ({
  ...(await load<typeof import("./live")>()),
  send: async (call: (r: typeof fake) => unknown) => call(fake),
}));
const { DatabaseOfSecret, verdict } = await import("./DatabaseTest");

afterEach(cleanup);

const reader: DatabaseAccount = {
  superuser: false,
  create_role: false,
  create_db: false,
  bypass_rls: false,
  replication: false,
  server_files: false,
  readable: 1,
  writable: 0,
};
const b = {
  id: "gwb_1",
  kind: "pg" as const,
  name: "shop",
  spec: {
    secret_id: "se_1",
    host: "db.example.com",
    port: 5432,
    user: "agent_read",
    database: "shop",
    read_only: true,
  },
};

test("a user who may not change bindings sees the database and no test", () => {
  render(<DatabaseOfSecret b={b} canTest={false} />);
  expect(screen.getByText("shop on db.example.com:5432 as agent_read. Agents ask for it as shop.")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

test("a refusal says what to check, and the next test replaces it", async () => {
  render(<DatabaseOfSecret b={b} canTest />);
  const press = () => userEvent.click(screen.getByRole("button", { name: "Test user" }));
  fake.testDatabase.mockRejectedValueOnce(new Error("the database refused the user or the password"));
  await press();
  expect(screen.getByRole("status").textContent).toBe("the database refused the user or the password");
  fake.testDatabase.mockResolvedValueOnce(reader);
  await press();
  expect(fake.testDatabase).toHaveBeenLastCalledWith("gwb_1");
  expect(screen.getByRole("status").textContent).toBe("It can read 1 table or view.It can change none.");
});

test("a user with too many rights is called out", () => {
  expect(verdict({ ...reader, superuser: true, writable: 9 }, false)).toEqual({
    bad: true,
    lines: ["This user is a superuser, so agents' queries are refused. Save a user with only the rights agents need."],
  });
  expect(verdict(reader, true).bad).toBe(false);
  // A user that writes is wrong only where agents should only read.
  expect(verdict({ ...reader, writable: 1200 }, false)).toEqual({
    bad: false,
    lines: ["It can read 1 table or view.", "It can change 1,200 tables and views."],
  });
  const writes = verdict({ ...reader, writable: 2 }, true);
  expect(writes.bad).toBe(true);
  expect(writes.lines[2]).toMatch(/^Read only stops mistakes/);
  const all = { server_files: true, create_role: true, bypass_rls: true, replication: true, create_db: true };
  const powers = verdict({ ...reader, ...all, readable: 0 }, false);
  expect(powers.bad).toBe(true);
  expect(powers.lines[0]).toMatch(/can read no table or view yet/);
  expect(powers.lines[2]).toMatch(/files on the server.*make users.*row-level security.*replication, make databases/);
});
