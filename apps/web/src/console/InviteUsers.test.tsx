import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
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
      send={send}
      onDone={onDone}
      onClose={() => {}}
      {...props}
    />,
  );
  return { send, onDone };
};

const paste = (text: string) =>
  fireEvent.change(screen.getByRole("textbox", { name: "Email addresses" }), { target: { value: text } });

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
  expect((screen.getByRole("textbox", { name: "Email addresses" }) as HTMLTextAreaElement).value).toBe("new@acme.test");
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
