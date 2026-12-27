import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const sync = {
  id: "y1",
  project_id: "p1",
  environment_id: "e1",
  env: "staging",
  connection_id: "c1",
  name: "staging to web",
  provider: "render",
  scope: { service_id: "srv-abc" },
  options: { prefix: "", suffix: "", existing: "keep", deletion: "keep" },
  auto_sync: false,
  attempts: 0,
  next_run_at: null as string | null,
  state: "ok",
  stale: true,
  managed: 0,
  last_error: null,
  last_report: null,
  last_run_at: null,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
};

const fake = {
  listIntegrationProviders: vi.fn(async () => [
    {
      id: "render",
      name: "Render",
      category: "hosting",
      capabilities: {},
      auth: [],
      config: [],
      scope: [],
      available: true,
    },
  ]),
  listConnections: vi.fn(async () => [
    {
      id: "c1",
      project_id: "p1",
      name: "Render team",
      provider: "render",
      auth_method: "api-key",
      config: {},
      credentials: {},
      syncs: 1,
      created_at: "2026-12-10T08:00:00Z",
      updated_at: "2026-12-10T08:00:00Z",
    },
  ]),
  listClusters: vi.fn(async () => []),
  listSyncs: vi.fn(async () => [sync]),
  runSync: vi.fn(async () => ({ ...sync, state: "failed", stale: false, last_error: "auth" })),
  setAutoSync: vi.fn(async (_p: string, _id: string, on: boolean) => ({ ...sync, auto_sync: on })),
  deleteSync: vi.fn(async () => undefined),
};

const polling = { allowed: true };
vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  // Every connection here is the page's own project's.
  projectNameOf: () => undefined,
  projectIdOf: () => undefined,
  pollingAllowed: () => polling.allowed,
}));

const { LiveSyncs, autoLine, importSummary } = await import("./syncs");

test("a project's syncs show their state, and Run now reports a failure in words", async () => {
  const say = vi.fn();
  render(<LiveSyncs project="billing" say={say} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  expect(screen.getByText("Out of date")).toBeTruthy();
  expect(screen.getAllByText("Render team").length).toBeGreaterThan(0);
  fireEvent.click(screen.getByRole("button", { name: "Run staging to web now" }));
  await waitFor(() =>
    expect(say).toHaveBeenCalledWith("The other system refused the sign-in. Check the connection's sign-in secret."),
  );
  expect(fake.runSync).toHaveBeenCalledWith(expect.anything(), "y1");
});

test("a sync shows when it last ran", async () => {
  const last_run_at = new Date(Date.now() - 2 * 3600_000 - 60_000).toISOString();
  const [sync] = await fake.listSyncs();
  fake.listSyncs.mockResolvedValueOnce([{ ...sync, last_run_at } as never]);
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/2h ago/)).toBeTruthy();
});

test("a sync says what it will do by itself after a change or a failure", () => {
  const base = { auto_sync: true, stale: false, state: "ok", attempts: 0, next_run_at: null };
  expect(autoLine(base)).toBe("");
  expect(autoLine({ ...base, stale: true })).toBe("Syncs by itself in a few seconds.");
  expect(autoLine({ ...base, state: "failed", attempts: 2, next_run_at: "2026-12-10T08:01:00Z" })).toMatch(
    /^Tries again at .+ \(failed 2 times\)\.$/,
  );
  // A run that stopped without a result counts no failed try.
  expect(autoLine({ ...base, state: "failed", next_run_at: "2026-12-10T08:01:00Z" })).toBe(
    "Runs again by itself in a few seconds.",
  );
  expect(autoLine({ ...base, state: "failed", attempts: 6 })).toMatch(/^Stopped trying/);
  expect(autoLine({ ...base, auto_sync: false, stale: true })).toMatch(/^Automatic runs are off/);
  expect(autoLine({ ...base, auto_sync: false, state: "failed" })).toBe("");
});

test("automatic runs are turned on from the sync's row", async () => {
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/Automatic runs are off/)).toBeTruthy();
  fireEvent.click(screen.getByRole("switch", { name: "Sync staging to web by itself when a secret changes" }));
  await waitFor(() => expect(fake.setAutoSync).toHaveBeenCalledWith(expect.anything(), "y1", true));
  expect(await screen.findByText("Syncs by itself in a few seconds.")).toBeTruthy();
});

test("a sync is removed from its row's menu, after a confirmation, with no red link on the row", async () => {
  const say = vi.fn();
  render(<LiveSyncs project="billing" say={say} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Remove/ })).toBeNull();
  fireEvent.keyDown(screen.getByRole("button", { name: "Actions for staging to web" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Remove" }));
  const dialog = await screen.findByRole("alertdialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed the sync"));
  expect(fake.deleteSync).toHaveBeenCalledWith("y1", false);
});

test("removing a sync can delete the keys it wrote, where the other system allows it", async () => {
  fake.listIntegrationProviders.mockResolvedValueOnce([
    {
      id: "render",
      name: "Render",
      category: "hosting",
      capabilities: { delete: true },
      auth: [],
      config: [],
      scope: [],
      available: true,
    },
  ] as never);
  fake.listSyncs.mockResolvedValueOnce([{ ...sync, managed: 3 }]);
  const say = vi.fn();
  render(<LiveSyncs project="billing" say={say} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  fireEvent.keyDown(screen.getByRole("button", { name: "Actions for staging to web" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Remove" }));
  const dialog = await screen.findByRole("alertdialog");
  fireEvent.click(within(dialog).getByRole("switch", { name: "Also delete the 3 keys it wrote in Render" }));
  fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed the sync and the keys it wrote"));
  expect(fake.deleteSync).toHaveBeenLastCalledWith("y1", true);
});

test("a new sync says what happens to keys already there, and sends the choice", async () => {
  const createSync = vi.fn(async () => sync);
  Object.assign(fake, { createSync });
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Add sync" }));
  const form = await screen.findByRole("form", { name: "Add a sync" });
  for (let i = 0; i < 2; i++) fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  expect(within(form).getByText(/is skipped and named in the run/)).toBeTruthy();
  fireEvent.click(within(form).getByRole("combobox", { name: "Keys already there" }));
  fireEvent.click(await screen.findByRole("option", { name: /Overwrite them/ }));
  expect(within(form).getByText(/this sync manages it from now on/)).toBeTruthy();
  fireEvent.submit(form);
  await waitFor(() => expect(createSync).toHaveBeenCalled());
  expect(createSync.mock.calls[0]).toEqual(
    expect.arrayContaining([expect.objectContaining({ options: expect.objectContaining({ existing: "take-over" }) })]),
  );
});

test("someone who does not manage the project gets one note instead of an error and enabled buttons", async () => {
  const refused = Object.assign(new Error("Forbidden"), { problem: { status: 403 } });
  fake.listConnections.mockRejectedValueOnce(refused);
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/Only the project's admins manage syncs/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Connect a system/ })).toBeNull();
  expect(screen.queryByText(/No syncs in/)).toBeNull();
});

test("a run's counts say what was unchanged", async () => {
  const { runSummary } = await import("./syncs");
  expect(runSummary({ created: 0, updated: 0, deleted: 0, unchanged: 5 })).toBe("5 unchanged");
  expect(runSummary({ created: 2, updated: 1 })).toBe("2 added, 1 changed");
  expect(runSummary({})).toBe("nothing to change");
});

test("a sync waiting for its automatic run is read again only while the page is in use", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    fake.listSyncs.mockImplementation(async () => [{ ...sync, auto_sync: true, next_run_at: "2026-12-10T08:05:00Z" }]);
    render(<LiveSyncs project="billing" say={vi.fn()} />);
    expect(await screen.findByText(/staging to web/)).toBeTruthy();
    const before = fake.listSyncs.mock.calls.length;

    // Left open in a background tab or on a screen nobody is at: no reads, so the database can pause.
    polling.allowed = false;
    await vi.advanceTimersByTimeAsync(35_000);
    expect(fake.listSyncs.mock.calls.length).toBe(before);

    polling.allowed = true;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(fake.listSyncs.mock.calls.length).toBeGreaterThan(before);
  } finally {
    polling.allowed = true;
    fake.listSyncs.mockImplementation(async () => [sync]);
    vi.useRealTimers();
  }
});

test("Add sync connects another system from its Connection field, with the full catalog", async () => {
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Add sync" }));
  const sync = await screen.findByRole("form", { name: "Add a sync" });
  fireEvent.click(within(sync).getByRole("button", { name: "Connect another system" }));
  expect(await screen.findByRole("dialog", { name: "Add a connection" })).toBeTruthy();
  expect(screen.queryByRole("form", { name: "Add a sync" })).toBeNull();
});

test("with nothing connected yet, Add sync starts by connecting a system", async () => {
  fake.listConnections.mockResolvedValueOnce([]);
  fake.listSyncs.mockResolvedValueOnce([]);
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  const add = await screen.findByRole("button", { name: "Add sync" });
  await waitFor(() => expect(fake.listSyncs).toHaveBeenCalled());
  expect(add.hasAttribute("disabled")).toBe(false);
  fireEvent.click(add);
  expect(await screen.findByRole("dialog", { name: "Add a connection" })).toBeTruthy();
});

test("an import from the sync's row copies the other system's keys, keeping ours unless asked", async () => {
  const importSync = vi.fn(async () => ({ created: 2, updated: 1, unchanged: 4, skipped: 0, error: null }));
  Object.assign(fake, { importSync });
  fake.listIntegrationProviders.mockResolvedValueOnce([
    {
      id: "render",
      name: "Render",
      category: "hosting",
      capabilities: { import: true },
      auth: [],
      config: [],
      scope: [],
      available: true,
    },
  ] as never);
  const say = vi.fn();
  render(<LiveSyncs project="billing" say={say} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  fireEvent.keyDown(screen.getByRole("button", { name: "Actions for staging to web" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Import from Render" }));
  const form = await screen.findByRole("form", { name: "Import from Render" });
  expect(within(form).getByText(/keeps its value/)).toBeTruthy();
  fireEvent.click(within(form).getByRole("switch", { name: "Replace values staging already has" }));
  fireEvent.submit(form);
  await waitFor(() =>
    expect(say).toHaveBeenCalledWith("Imported from Render: 2 added, 1 replaced, 4 already the same"),
  );
  expect(importSync).toHaveBeenCalledWith("y1", true);
});

test("a system that gives no values back offers no import", async () => {
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  fireEvent.keyDown(screen.getByRole("button", { name: "Actions for staging to web" }), { key: "Enter" });
  expect(await screen.findByRole("menuitem", { name: "Remove" })).toBeTruthy();
  expect(screen.queryByRole("menuitem", { name: /Import/ })).toBeNull();
  expect(importSummary({ created: 0, updated: 0, unchanged: 0, skipped: 3 })).toBe("3 left as they were");
});
