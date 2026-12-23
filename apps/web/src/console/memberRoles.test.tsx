import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { Members } from "./Console";
import * as seed from "./data";
import * as live from "./live";
import { changeRole, roleName } from "./memberRoles";
import { paid, type HeldRole } from "./paid";
import { can } from "./permissions";
import { PlanContext, type PlanId } from "./plans";
import { UserPage } from "./UserPage";

const lea = seed.members.find((m) => m.role === "Member" && !m.invited)!;
const support = { id: "rol_support", name: "Support" };
const give = vi.fn(async () => {});

const build = (held: HeldRole | null = support) => {
  paid.memberRoles = {
    load: async () => ({ roles: [support], held: new Map(held ? [[lea.email, held]] : []) }),
    give,
  };
};
const acl = { can, isAdmin: true, pm: {}, preview: () => {} } as unknown as Parameters<typeof Members>[0]["acl"];
const members = (tab?: string, plan: PlanId = "Enterprise") =>
  render(
    <PlanContext.Provider value={plan}>
      <Members acl={acl} tab={tab} />
    </PlanContext.Provider>,
  );
const roleMenu = () => screen.getByRole("combobox", { name: `Role of ${lea.name}` });

beforeEach(() => give.mockReset());
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete paid.memberRoles;
  delete paid.pages["members/roles"];
});

test("the Users list and a user's page name the added role a member holds", async () => {
  build();
  members();
  await waitFor(() => expect(roleMenu().textContent).toBe("Support"));
  cleanup();
  render(<UserPage email={lea.email} pm={{}} agents={[]} sessions={[]} />);
  expect(await within(screen.getByRole("region", { name: "Details" })).findByText("Support")).toBeTruthy();
});

test("a role that ended says so, and gives the user the built-in name elsewhere", async () => {
  build({ ...support, ended: true });
  members();
  await waitFor(() => expect(roleMenu().textContent).toBe("Support (ended)"));
  expect(roleName("Member", { ...support, ended: true })).toBe("Member");
  expect(roleName("Admin", support)).toBe("Admin");
});

test("a role that opens every project shows so in the Projects column", async () => {
  build({ ...support, everyProject: true });
  members();
  const row = () => within(roleMenu().closest("tr")!);
  expect(row().queryByText("All projects")).toBeNull();
  expect(await row().findByText("All projects")).toBeTruthy();
});

test("a held role stays on screen on a plan that gives none", async () => {
  build();
  members(undefined, "Team");
  await waitFor(() => expect(roleMenu().textContent).toBe("Support"));
});

test("without a build that adds roles the list shows the built-in ones, and Roles is the plan's", () => {
  members();
  expect(roleMenu().textContent).toBe("Member");
  cleanup();
  members("roles", "Free");
  expect(screen.queryByText("The roles page")).toBeNull();
});

test("a build's Roles page shows on every plan", () => {
  paid.pages["members/roles"] = () => <p>The roles page</p>;
  members("roles", "Free");
  expect(screen.getByText("The roles page")).toBeTruthy();
});

test("an admin becomes a member before they get an added role", async () => {
  build(null);
  vi.spyOn(live, "isLive").mockReturnValue(true);
  const setRole = vi.spyOn(live.remote, "setRole").mockResolvedValue(undefined as never);
  const became = vi.fn();
  give.mockRejectedValueOnce(new Error("no"));
  await expect(changeRole("a@x.example", { role: "Admin" }, { added: support }, became)).rejects.toThrow("no");
  expect(setRole).toHaveBeenCalledWith("a@x.example", "Member");
  // Giving the role failed: the screen shows what they are now, a plain member.
  expect(became.mock.calls).toEqual([["Member", null]]);
});

test("picking Member takes an added role away, and picking Admin leaves that to the API", async () => {
  build();
  vi.spyOn(live, "isLive").mockReturnValue(true);
  const setRole = vi.spyOn(live.remote, "setRole").mockResolvedValue(undefined as never);
  const from = { role: "Member", held: support };
  await changeRole("a@x.example", from, { builtIn: "Member" }, () => {});
  expect(give).toHaveBeenCalledWith("a@x.example", null);
  expect(setRole).not.toHaveBeenCalled();
  give.mockClear();
  await changeRole("a@x.example", from, { builtIn: "Admin" }, () => {});
  expect(setRole).toHaveBeenCalledWith("a@x.example", "Admin");
  expect(give).not.toHaveBeenCalled();
});

test("Change role compares the built-in roles and saves the one picked", async () => {
  members();
  const row = within(roleMenu().closest("tr")!);
  fireEvent.keyDown(row.getByRole("button", { name: `Actions for ${lea.name}` }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Change role" }));
  const dialog = within(await screen.findByRole("dialog"));
  const save = dialog.getByRole("button", { name: "Change role" });
  expect(save).toBeDisabled();
  fireEvent.click(dialog.getByRole("radio", { name: /Admin/ }));
  expect(dialog.getByText(/Gains/)).toBeTruthy();
  fireEvent.click(save);
  await waitFor(() => expect(roleMenu().textContent).toBe("Admin"));
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("a user with an added role is not offered the built-in comparison", async () => {
  build();
  members();
  await waitFor(() => expect(roleMenu().textContent).toBe("Support"));
  fireEvent.keyDown(screen.getByRole("button", { name: `Actions for ${lea.name}` }), { key: "Enter" });
  await screen.findByRole("menu");
  expect(screen.queryByRole("menuitem", { name: "Change role" })).toBeNull();
});
