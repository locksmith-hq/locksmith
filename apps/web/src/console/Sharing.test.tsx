import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { Client } from "@locksmith/control-plane-client";
import * as seed from "./data";
import { setLivePlan } from "./plans";
import { ShareSheet, SharedLinkPage, Sharing } from "./Sharing";

const prod = seed.secrets.find((s) => seed.isProd(s.project, s.env))!;
const dev = seed.secrets.find((s) => !seed.isProd(s.project, s.env))!;

/** From the secret to the link's limits, the last step. */
const next = () => fireEvent.click(screen.getByRole("button", { name: "Next" }));

test("a saved secret's link is made from its row and shown once", async () => {
  const onMade = vi.fn();
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} onMade={onMade} />);
  expect(screen.getByText(`Share ${dev.name}`)).toBeTruthy();
  // No value field: a saved secret is shared as it is stored.
  expect(screen.queryByLabelText("Value")).toBeNull();
  next();
  fireEvent.click(screen.getByRole("button", { name: "Create link" }));
  const link = (await screen.findByLabelText("Share link")) as HTMLInputElement;
  expect(link.value).toMatch(/#\/s\/[A-Za-z0-9_-]{43}$/);
  expect(onMade).toHaveBeenCalledWith(
    expect.objectContaining({ secret: { project: dev.project, env: dev.env, name: dev.name } }),
  );
});

test("a production secret needs its name typed first", () => {
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={prod} />);
  next();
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

test("a link that no longer works says so before anyone asks for the value, and counts no view", async () => {
  const openShare = vi.fn();
  const client = (checkShare: () => Promise<void>) => ({ checkShare, openShare }) as unknown as Client;
  const key = "A".repeat(43);
  const gone = render(
    <SharedLinkPage
      client={client(() => Promise.reject(Object.assign(new Error("gone"), { status: 404 })))}
      linkKey={key}
    />,
  );
  await screen.findByText("Link unavailable");
  gone.unmount();
  // A link that was cut off in a chat never reaches the API.
  const cut = render(<SharedLinkPage client={client(() => Promise.resolve())} linkKey="short" />);
  await screen.findByText("Link unavailable");
  cut.unmount();
  const live = render(<SharedLinkPage client={client(() => Promise.resolve())} linkKey={key} />);
  await screen.findByRole("button", { name: "Reveal secret" });
  live.unmount();
  // A check that fails for another reason does not call the link dead.
  render(<SharedLinkPage client={client(() => Promise.reject(new Error("offline")))} linkKey={key} />);
  await screen.findByRole("button", { name: "Reveal secret" });
  expect(openShare).not.toHaveBeenCalled();
});

test("a link made from a secret's row is listed on the Secret sharing pages", async () => {
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} />);
  next();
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

test("a link can be made with no expiration and no view limit, after a warning", async () => {
  const onMade = vi.fn();
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} onMade={onMade} />);
  next();
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(screen.getByRole("checkbox", { name: "No expiration" }));
  expect(screen.getByText("Never expires")).toBeTruthy();
  fireEvent.click(screen.getByRole("checkbox", { name: "No view limit" }));
  expect(screen.getByText("Never expires and has no view limit")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Create link" }));
  await screen.findByLabelText("Share link");
  expect(onMade).toHaveBeenCalledWith(expect.objectContaining({ expires: null, maxViews: null }));
  seed.shares.shift();
});

test("the view limit is a whole number from 1 to 999 and the expiration a time ahead", () => {
  render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} />);
  next();
  const create = screen.getByRole("button", { name: "Create link" }) as HTMLButtonElement;
  const views = screen.getByLabelText("Maximum views");
  fireEvent.change(views, { target: { value: "1000" } });
  expect(screen.getByText("Enter a whole number from 1 to 999.")).toBeTruthy();
  expect(create.disabled).toBe(true);
  fireEvent.change(views, { target: { value: "250" } });
  expect(create.disabled).toBe(false);
  fireEvent.change(screen.getByLabelText("Time"), { target: { value: "" } });
  expect(screen.getByText("Pick a date and time.")).toBeTruthy();
  expect(create.disabled).toBe(true);
});

test("a plan's limits on links are the form's, and a link without an end is not offered", () => {
  setLivePlan({
    plan: { id: "free" },
    features: [],
    limits: { users: 3, projects: 3, share_link_days: 30, share_link_views: 100 },
  });
  try {
    render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} />);
    next();
    expect(screen.queryByRole("checkbox", { name: "No expiration" })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "No view limit" })).toBeNull();
    const views = screen.getByLabelText("Maximum views");
    fireEvent.change(views, { target: { value: "101" } });
    expect(screen.getByText("Enter a whole number from 1 to 100.")).toBeTruthy();
    fireEvent.change(views, { target: { value: "100" } });
    const create = screen.getByRole("button", { name: "Create link" }) as HTMLButtonElement;
    expect(create.disabled).toBe(false);
  } finally {
    setLivePlan(null);
  }
});

test("a link with no limits is listed as such", () => {
  seed.shares.unshift({
    id: "shr_open",
    label: "Lasting link",
    by: "Tomer Levy",
    project: "billing",
    created: seed.shares[0]!.created,
    expires: null,
    views: 4,
    maxViews: null,
  });
  render(<Sharing secrets={[]} project="billing" />);
  expect(screen.getByText("No expiration")).toBeTruthy();
  expect(screen.getByText("· No limit")).toBeTruthy();
  seed.shares.shift();
});

test("a time that came too close while the dialog was open is caught on submit", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    render(<ShareSheet open onClose={() => undefined} secrets={[]} secret={dev} />);
    next();
    // The dialog picked one day from now; a day passes before Create link is pressed.
    vi.setSystemTime(Date.now() + 86_400_000);
    fireEvent.submit(screen.getByRole("form", { name: "Share a secret" }));
    expect(screen.getAllByText("Pick a time at least one minute from now.")).toHaveLength(1);
    // Nothing was sent: no link comes.
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByLabelText("Share link")).toBeNull();
  } finally {
    vi.useRealTimers();
  }
});
