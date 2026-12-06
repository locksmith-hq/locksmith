import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import * as seed from "./data";
import { ShareSheet, SharedLinkPage, Sharing } from "./Sharing";

const prod = seed.secrets.find((s) => seed.isProd(s.project, s.env))!;
const dev = seed.secrets.find((s) => !seed.isProd(s.project, s.env))!;

test("a saved secret's link is made from its row and shown once", async () => {
  const onMade = vi.fn();
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} onMade={onMade} />);
  expect(screen.getByText(`Share ${dev.name}`)).toBeTruthy();
  // No value field: a saved secret is shared as it is stored.
  expect(screen.queryByLabelText("Value")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Create link" }));
  const link = (await screen.findByLabelText("Share link")) as HTMLInputElement;
  expect(link.value).toMatch(/#\/s\/[A-Za-z0-9_-]{43}$/);
  expect(onMade).toHaveBeenCalledWith(
    expect.objectContaining({ secret: { project: dev.project, env: dev.env, name: dev.name } }),
  );
});

test("a production secret needs its name typed first", () => {
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={prod} />);
  const create = screen.getByRole("button", { name: "Create link" }) as HTMLButtonElement;
  expect(create.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText(`Type ${prod.name} to confirm`), { target: { value: prod.name } });
  expect(create.disabled).toBe(false);
});

test("a link that opens nothing says so", async () => {
  render(<SharedLinkPage linkKey={"A".repeat(43)} />);
  fireEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
  await waitFor(() => expect(screen.getByText("Link unavailable")).toBeTruthy());
});

test("a link made from a secret's row is listed on the Secret sharing pages", async () => {
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} />);
  fireEvent.click(screen.getByRole("button", { name: "Create link" }));
  await screen.findByLabelText("Share link");
  const made = seed.shares[0]!;
  expect(made).toMatchObject({ project: dev.project, label: `${dev.name} from ${dev.env}` });
  render(<Sharing secrets={[]} project={dev.project} />);
  expect(screen.getAllByText(made.label).length).toBeGreaterThan(0);
  seed.shares.shift();
});

test("a project's page lists only its links, and the workspace page names each link's project", () => {
  const { unmount } = render(<Sharing secrets={[]} project="billing" />);
  expect(screen.getByText("Stripe test key for the design agency")).toBeTruthy();
  expect(screen.queryByText("Wi-Fi for the offsite")).toBeNull();
  expect(screen.queryByText("Staging DB password for the contractor")).toBeNull();
  expect(screen.queryByRole("columnheader", { name: "Project" })).toBeNull();
  unmount();
  render(<Sharing secrets={[]} />);
  expect(screen.getByRole("columnheader", { name: "Project" })).toBeTruthy();
  expect(screen.getByText("Wi-Fi for the offsite")).toBeTruthy();
  expect(screen.getAllByText("Workspace").length).toBe(1);
});
