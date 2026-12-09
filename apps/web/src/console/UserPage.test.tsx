import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import * as seed from "./data";
import { UserPage, userHref } from "./UserPage";

const lea = seed.members.find((m) => m.email === "lea@acme.example")!;

test("a user's page shows their details, projects and groups on the Free plan", () => {
  render(<UserPage email={lea.email} pm={seed.projectMembers} agents={[]} sessions={[]} />);
  expect(screen.getByRole("heading", { name: lea.name, level: 1 })).toBeTruthy();
  const details = screen.getByRole("region", { name: "Details" });
  expect(within(details).getByText(lea.email)).toBeTruthy();
  expect(within(details).getByText("Member")).toBeTruthy();
  // Free has no groups feature, and her group is still listed (read-only).
  const groups = screen.getByRole("list", { name: "Groups" });
  expect(within(groups).getByText(lea.team)).toBeTruthy();
  // A grant to her opens the project without a role.
  const projects = screen.getByRole("table", { name: "Projects" });
  expect(within(projects).getByText("acme-api")).toBeTruthy();
  expect(screen.getByText("No agents")).toBeTruthy();
});

test("an unknown user says so, and links are by email", () => {
  render(<UserPage email="nobody@acme.example" pm={{}} agents={[]} sessions={[]} />);
  expect(screen.getByText("This user isn't here")).toBeTruthy();
  expect(userHref("a+b@acme.example")).toBe("#/members/user/a%2Bb%40acme.example");
});

test("an owner or admin can give another member a sign-in pass, and nobody else sees it", async () => {
  const me = seed.members[0]!.email;
  const { unmount } = render(
    <UserPage email={lea.email} pm={seed.projectMembers} agents={[]} sessions={[]} canManage viewerEmail={me} />,
  );
  const pass = screen.getByRole("group", { name: "Sign-in pass" });
  fireEvent.click(within(pass).getByRole("button", { name: "Give a sign-in pass" }));
  fireEvent.click(await screen.findByRole("button", { name: "Give pass" }));
  expect(await within(pass).findByText(/can sign in without a code until/)).toBeTruthy();
  unmount();

  // Not for a member who cannot manage users, and not on your own page.
  const { unmount: again } = render(
    <UserPage email={lea.email} pm={seed.projectMembers} agents={[]} sessions={[]} viewerEmail={me} />,
  );
  expect(screen.queryByRole("group", { name: "Sign-in pass" })).toBeNull();
  again();
  render(<UserPage email={me} pm={seed.projectMembers} agents={[]} sessions={[]} canManage viewerEmail={me} />);
  expect(screen.queryByRole("group", { name: "Sign-in pass" })).toBeNull();
});
