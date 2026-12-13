import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { InviteUsers, addressOf, parseAddresses, refusal, type InviteAccess } from "./InviteUsers";

const known = new Map<string, "user" | "invited">([
  ["dana@acme.test", "user"],
  ["sam@acme.test", "invited"],
]);

const open = (
  props: Partial<Parameters<typeof InviteUsers>[0]> = {},
  send = vi.fn(async (_email: string, _a: InviteAccess): Promise<{ url?: string; emailed?: boolean }> => ({
    url: "https://console.test/#/invite/t",
    emailed: false,
  })),
) => {
  const onDone = vi.fn();
  render(
    <InviteUsers
      roles={["Owner", "Admin", "Member"]}
      known={known}
      projects={["acme-api", "billing"]}
      groups={[{ id: "grp_1", name: "Platform" }]}
      projectRoles
      room={null}
      emailNote="Each user gets an email."
      search={async (text) =>
        [
          { email: "mina@acme.test", name: "Mina Park" },
          { email: "dana@acme.test", name: "Dana Levi" },
        ].filter((c) => c.email.includes(text) || c.name.toLowerCase().includes(text.toLowerCase()))
      }
      send={send}
      onDone={onDone}
      onClose={() => {}}
      {...props}
    />,
  );
  return { send, onDone };
};

const input = () => document.getElementById("invite-emails") as HTMLInputElement;
const paste = (text: string) => fireEvent.paste(input(), { clipboardData: { getData: () => text } });

it("reads an address out of a pasted name and refuses members, open invites and non-addresses", () => {
  expect(addressOf("Dana Levi <Dana@Acme.test>")).toBe("dana@acme.test");
  expect(addressOf("mailto:ops@acme.test;")).toBe("ops@acme.test");
  expect(refusal("dana@acme.test", known)).toMatch(/already a user/);
  expect(refusal("sam@acme.test", known)).toMatch(/open invite/);
  expect(refusal("not-an-address", known)).toMatch(/not an email address/);
  expect(refusal("new@acme.test", known)).toBeUndefined();
  expect(parseAddresses("Dana Levi <x@acme.test>; y@acme.test\nX@acme.test z@acme.test", known)).toEqual([
    { email: "x@acme.test", error: undefined },
    { email: "y@acme.test", error: undefined },
    { email: "z@acme.test", error: undefined },
  ]);
});

it("lists an address it cannot invite, keeps Send off until it is removed", () => {
  open();
  paste("dana@acme.test, new@acme.test");
  expect(screen.getByText("dana@acme.test is already a user of this workspace")).toBeTruthy();
  expect((screen.getByRole("button", { name: "Send invite" }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Remove" }));
  expect((screen.getByRole("button", { name: "Send invite" }) as HTMLButtonElement).disabled).toBe(false);
  expect(screen.getByText("new@acme.test")).toBeTruthy();
  expect(screen.queryByText(/dana@acme.test/)).toBeNull();
});

it("invites many addresses with the same role and projects", async () => {
  const { send, onDone } = open();
  paste("a@acme.test, B@acme.test\nc@acme.test");
  expect(screen.getByRole("button", { name: "Send 3 invites" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Add project" }));
  fireEvent.click(screen.getByRole("checkbox"));
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Send 3 invites" })));
  await waitFor(() => expect(send).toHaveBeenCalledTimes(3));
  const want = { role: "Member", projects: [{ project: "acme-api", role: "Developer" }], groups: ["grp_1"] };
  expect(send).toHaveBeenCalledWith("b@acme.test", want);
  expect(onDone).toHaveBeenCalledWith(expect.arrayContaining([{ email: "c@acme.test", access: want }]));
  expect(screen.getByRole("dialog", { name: "Invites sent" })).toBeTruthy();
  expect(screen.getAllByRole("button", { name: /Copy invite link for/ })).toHaveLength(3);
});

it("sets the role per user, and lists a refused address with its reason without stopping the others", async () => {
  const send = vi.fn(async (email: string, _a: InviteAccess): Promise<{ url?: string; emailed?: boolean }> => {
    if (email === "x@acme.test") throw new Error("This workspace has no room for another user");
    return { emailed: true };
  });
  open({}, send);
  paste("x@acme.test y@acme.test");
  fireEvent.click(screen.getByRole("radio", { name: "Per user" }));
  expect(screen.getByRole("combobox", { name: "Role for x@acme.test" })).toBeTruthy();
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Send 2 invites" })));
  await waitFor(() => expect(screen.getByText("This workspace has no room for another user")).toBeTruthy());
  expect(screen.getByText("Emailed")).toBeTruthy();
});

it("hides project roles and groups when the plan or build has none, and stops past the plan's room", () => {
  open({ projectRoles: false, room: 1 });
  expect(screen.queryByRole("button", { name: "Add project" })).toBeNull();
  expect(screen.getByText(/Every user can open every project/)).toBeTruthy();
  paste("one@acme.test two@acme.test");
  expect(screen.getByText(/room for 1 more user/)).toBeTruthy();
  expect((screen.getByRole("button", { name: "Send 2 invites" }) as HTMLButtonElement).disabled).toBe(true);
});

it("sends no project roles or groups for an Owner or Admin, which the dialog hid", async () => {
  const { send } = open();
  paste("boss@acme.test");
  fireEvent.click(screen.getByRole("button", { name: "Add project" }));
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("radio", { name: "Per user" }));
  fireEvent.click(screen.getByRole("combobox", { name: "Role for boss@acme.test" }));
  fireEvent.click(await screen.findByRole("option", { name: "Admin" }));
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Send invite" })));
  await waitFor(() => expect(send).toHaveBeenCalledWith("boss@acme.test", { role: "Admin", projects: [], groups: [] }));
});

it("finds users by name as you type, leaves out workspace users, and takes a typed address", async () => {
  const { send } = open();
  const user = userEvent.setup();
  await user.type(input(), "a");
  const mina = await screen.findByRole("option", { name: /Mina Park/ });
  // Dana is already a user of this workspace, so she is not offered.
  expect(screen.queryByRole("option", { name: /Dana Levi/ })).toBeNull();
  fireEvent.click(mina);
  await user.type(input(), "ops@acme.test,");
  expect([...document.querySelectorAll("[data-slot=combobox-chip]")].map((c) => c.textContent)).toEqual([
    "mina@acme.test",
    "ops@acme.test",
  ]);
  // The open list hides the rest of the dialog from the accessibility tree until it closes.
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Send 2 invites", hidden: true })));
  await waitFor(() => expect(send).toHaveBeenCalledTimes(2));
  expect(send).toHaveBeenCalledWith("mina@acme.test", expect.anything());
  expect(send).toHaveBeenCalledWith("ops@acme.test", expect.anything());
});
