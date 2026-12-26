// @vitest-environment jsdom
// Adding a database with an API: what is sent, that the password only ever goes to the sealer, and what the user reads
// when something is refused.
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

const fake = vi.hoisted(() => ({ addWithBinding: vi.fn() }));
vi.mock("./live", async (load) => ({
  ...(await load<typeof import("./live")>()),
  isLive: () => true,
  send: async (call: (r: typeof fake) => unknown) => call(fake),
}));
const { AddDatabase } = await import("./Database");
const { useBindings } = await import("./pages/bindings-data");

const onAdded = vi.fn();
beforeEach(() => {
  vi.clearAllMocks();
  useBindings.set([]);
  fake.addWithBinding.mockImplementation(async (_p, _e, _n, _v, b) => ({
    id: "sec_new",
    waits: false,
    binding: { id: "gwb_1", ...b },
  }));
  render(<AddDatabase project="shop" env="dev" taken={["DB_1"]} onAdded={onAdded} onClose={() => undefined} />);
});
afterEach(cleanup);

const user = userEvent.setup();
const press = (name: string) => user.click(screen.getByRole("button", { name }));
const box = (name: RegExp) => screen.getByRole<HTMLInputElement>("textbox", { name });

test("a pasted URL fills in every field, and its password is never shown or kept", async () => {
  await user.type(box(/^Name/), "shop db");
  expect(screen.getByText("Agents ask for it as shop-db.")).toBeTruthy();
  await user.click(box(/^Host/));
  await user.paste("postgresql://agent%40corp:canary%2Fpw-1@DB.example.com:6432/shop?sslmode=require");
  expect([box(/^Host/).value, box(/^Port/).value, box(/^Database/).value]).toEqual(["db.example.com", "6432", "shop"]);
  await press("Next");
  expect(box(/^User/).value).toBe("agent@corp");
  await press("Add database");
  await waitFor(() => expect(onAdded).toHaveBeenCalledWith("SHOP_DB", "sec_new", false));
  expect(fake.addWithBinding).toHaveBeenCalledWith("shop", "dev", "SHOP_DB", "canary/pw-1", {
    kind: "pg",
    name: "shop-db",
    spec: {
      host: "db.example.com",
      port: 6432,
      user: "agent@corp",
      database: "shop",
      tls: "verify-full",
      read_only: true,
    },
  });
  expect(useBindings.get().map((b) => b.name)).toEqual(["shop-db"]);
  expect(document.body.textContent).not.toContain("canary");
});

test("nothing is sent until every field is right, and a refusal asks for the password again", async () => {
  await user.type(box(/^Name/), "db 1");
  await press("Next");
  expect(screen.getByText(/A host name or IPv4 address only/)).toBeTruthy();
  expect(screen.getByText(/The database's name on the server/)).toBeTruthy();
  await user.type(box(/^Host/), "db.example.com");
  await user.type(box(/^Database/), "shop");
  await press("Next");
  expect(screen.queryByRole("button", { name: "Add database" }), "the name is taken").toBeNull();
  await user.clear(box(/^Name/));
  await user.type(box(/^Name/), "db 2");
  await press("Next");
  await press("Add database");
  expect(screen.getByText(/The database user, like/)).toBeTruthy();
  expect(screen.getByText("Enter the user's password.")).toBeTruthy();
  expect(fake.addWithBinding).not.toHaveBeenCalled();

  await user.type(box(/^User/), "agent");
  await user.type(box(/^Password/), "long-enough");
  await user.click(screen.getByRole("switch", { name: "Read only" }));
  fake.addWithBinding.mockRejectedValueOnce(new Error("Changes are paused."));
  await press("Add database");
  expect(await screen.findByText("DB_2 was not added: Changes are paused. Enter the password again.")).toBeTruthy();
  expect(box(/^Password/).value).toBe("");
  await user.type(box(/^Password/), "long-enough");
  await press("Add database");
  await waitFor(() => expect(onAdded).toHaveBeenCalledTimes(1));
  expect(fake.addWithBinding.mock.lastCall![4].spec).toMatchObject({ port: 5432, read_only: false });
});
