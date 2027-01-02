import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";

const key = {
  id: "k1",
  project_id: "p1",
  project: "acme-api",
  name: "orders",
  description: "",
  spec: "aes-256-gcm",
  usage: "encrypt_decrypt",
  operations: ["encrypt", "decrypt", "generate_data_key", "re_encrypt"],
  state: "enabled",
  primary_version: 2,
  min_version: 1,
  rotation_days: 90,
  next_rotation_at: "2027-03-01T00:00:00Z",
  deletion_at: null,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};
const signing = {
  ...key,
  id: "k2",
  name: "releases",
  spec: "ed25519",
  usage: "sign_verify",
  operations: ["sign", "verify"],
};
const grant = { id: "g1", key_id: "k1", agent_id: "a1", agent: "ci", operations: ["encrypt"], created_at: "t" };
const usage = { keys: 2, keysLimit: 3, operations: 10, operationsLimit: 1000 };

const fake = {
  listKmsKeys: vi.fn(async () => [key, signing]),
  kmsPublicKey: vi.fn(async () => ({ key_id: "k2", version: 2, spec: "ed25519", public_key: "cHVibGljLWtleQ==" })),
  createKmsKey: vi.fn(async (project: string, body: { name: string; spec: string }) => ({
    ...key,
    id: "k3",
    project,
    ...body,
  })),
  getKmsKey: vi.fn(async () => key),
  listKmsKeyVersions: vi.fn(async () => [
    { version: 2, retired: false, has_public_key: false, created_at: "2026-12-05T00:00:00Z" },
    { version: 1, retired: false, has_public_key: false, created_at: "2026-12-01T00:00:00Z" },
  ]),
  listKmsGrants: vi.fn(async (keyId: string) => (keyId === "k1" ? [grant] : [])),
  giveKmsGrant: vi.fn(),
  changeKmsGrant: vi.fn(async (_k: string, _g: string, operations: string[]) => ({ ...grant, operations })),
  removeKmsGrant: vi.fn(async () => undefined),
  updateKmsKey: vi.fn(async (_k: string, body: object) => ({ ...key, ...body })),
  rotateKmsKey: vi.fn(async () => ({ ...key, primary_version: 3 })),
  kmsEvents: vi.fn(async () => ({
    events: [
      {
        seq: 2,
        id: "e2",
        at: "2026-12-02T00:00:00Z",
        kind: "kms.used",
        category: "secrets",
        actor: "agent:a1",
        target: "agent:a1",
        outcome: "denied",
        attrs: { kms_key_id: { id: "k1" }, operation: { text: "decrypt" }, reason: { code: "operation_not_allowed" } },
        prev_digest: "",
        digest: "",
      },
    ],
    next: null,
  })),
  kmsUsage: vi.fn(async () => usage),
  kmsDefaults: vi.fn(async () => ({ rotation_days: 90 as number | null, deletion_days: 30 })),
  setKmsDefaults: vi.fn(async (body: { rotation_days?: number; deletion_days?: number }) => ({
    rotation_days: body.rotation_days || null,
    deletion_days: body.deletion_days ?? 30,
  })),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  agentNames: () => ["ci", "reviewer"],
  projectNameOf: () => "acme-api",
  refName: (ref: string) => (ref === "agent:a1" ? "ci" : ref),
}));

const { setManagedProjects, setPermissions } = await import("../permissions");
const { LiveKeys, LiveActivity } = await import("./kms-live");
const { LiveClients } = await import("./kms-live/Clients");
const { LiveSettings } = await import("./kms-live/Settings");

beforeEach(() => {
  location.hash = "";
});

const pagerText = () => within(screen.getByRole("navigation", { name: /^Pages of/ })).getByRole("status").textContent;

test("the keys list shows each key's real type", async () => {
  render(<LiveKeys say={vi.fn()} />);
  expect(await screen.findByText("orders")).toBeTruthy();
  expect(screen.getByText("AES-256-GCM")).toBeTruthy();
  const table = screen.getByRole("table");
  expect(within(table).getByText("Ed25519")).toBeTruthy();
  expect(document.body.textContent).not.toMatch(/quantum/i);
  expect(within(table).getAllByText("acme-api").length).toBe(2);
  // The summary: two keys of a plan's three, how many are enabled, and the month's operations on a meter.
  const summary = screen.getByRole("group", { name: "Key summary" });
  expect(within(summary).getAllByRole("meter", { name: "Plan limit" }).length).toBe(2);
  expect(within(summary).getByText("Enabled")).toBeTruthy();
});

test("the keys list filters by search and pages ten keys at a time", async () => {
  const many = Array.from({ length: 12 }, (_, i) => ({
    ...key,
    id: `m${i}`,
    name: `key-${String(i).padStart(2, "0")}`,
  }));
  fake.listKmsKeys.mockResolvedValueOnce([...many, signing]);
  render(<LiveKeys say={vi.fn()} />);
  expect(await screen.findByText("key-00")).toBeTruthy();
  expect(screen.queryByText("releases")).toBeNull();
  expect(pagerText()).toBe("1 to 10 of 13 keys");
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(screen.getByText("releases")).toBeTruthy();
  expect(pagerText()).toBe("11 to 13 of 13 keys");
  // A search starts again on the first page.
  fireEvent.change(screen.getByRole("searchbox", { name: "Search keys" }), { target: { value: "ed25519" } });
  expect(screen.getByText("releases")).toBeTruthy();
  expect(screen.queryByText("key-00")).toBeNull();
});

test("a new key is AES-256-GCM unless another type is picked, and opens on its page", async () => {
  const say = vi.fn();
  render(<LiveKeys say={say} />);
  fireEvent.click(await screen.findByRole("button", { name: /Create key/ }));
  fireEvent.change(screen.getByPlaceholderText("order-data"), { target: { value: "payments" } });
  fireEvent.submit(screen.getByRole("form", { name: "Create key" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Created payments"));
  expect(fake.createKmsKey).toHaveBeenCalledWith("acme-api", {
    name: "payments",
    spec: "aes-256-gcm",
    rotation_days: 90,
  });
  expect(location.hash).toBe("#/app/keys/keys/k3");
});

test("a plan limit on a new key shows the API's words", async () => {
  fake.createKmsKey.mockRejectedValueOnce(
    Object.assign(new Error("Your plan allows 3 keys. Upgrade to add more (Plan and billing)."), {
      status: 403,
    }),
  );
  render(<LiveKeys say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Create key/ }));
  fireEvent.change(screen.getByPlaceholderText("order-data"), { target: { value: "payments" } });
  fireEvent.submit(screen.getByRole("form", { name: "Create key" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/Your plan allows 3 keys/);
});

test("a name the API would refuse is caught before the call", async () => {
  fake.createKmsKey.mockClear();
  render(<LiveKeys say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Create key/ }));
  fireEvent.change(screen.getByPlaceholderText("order-data"), { target: { value: "-bad name" } });
  fireEvent.submit(screen.getByRole("form", { name: "Create key" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/starting with a letter or number/);
  expect(fake.createKmsKey).not.toHaveBeenCalled();
});

test("a workspace that used its monthly operations is told so", async () => {
  fake.kmsUsage.mockResolvedValueOnce({ ...usage, operations: 1000 });
  render(<LiveKeys say={vi.fn()} />);
  expect(await screen.findByText("Operations limit reached.")).toBeTruthy();
});

test("someone who may not read the keys gets one note instead of an error", async () => {
  fake.listKmsKeys.mockRejectedValueOnce(Object.assign(new Error("Forbidden"), { status: 403 }));
  render(<LiveKeys say={vi.fn()} />);
  expect(await screen.findByText(/You cannot see this project's keys/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Create key/ })).toBeNull();
});

test("a key's page offers only its own operations, and a tick changes the agent's grant", async () => {
  const say = vi.fn();
  render(<LiveKeys sub="k1" say={say} />);
  fireEvent.mouseDown(await screen.findByRole("tab", { name: /Access/ }));
  const decrypt = await screen.findByRole("checkbox", { name: "ci may decrypt with orders" });
  expect(screen.queryByRole("checkbox", { name: /may sign with orders/ })).toBeNull();
  expect(screen.getByRole("checkbox", { name: "reviewer may data key with orders" })).toBeTruthy();
  fireEvent.click(decrypt);
  await waitFor(() => expect(fake.changeKmsGrant).toHaveBeenCalledWith("k1", "g1", ["encrypt", "decrypt"]));
  expect(say).toHaveBeenCalledWith("Allowed decrypt on orders for ci");
  // Unticking the last operation removes the grant.
  fireEvent.click(screen.getByRole("checkbox", { name: "ci may encrypt with orders" }));
  await waitFor(() => expect(fake.changeKmsGrant).toHaveBeenLastCalledWith("k1", "g1", ["decrypt"]));
});

test("rotating and turning off automatic rotation go to the API", async () => {
  const say = vi.fn();
  render(<LiveKeys sub="k1" say={say} />);
  fireEvent.click(await screen.findByRole("button", { name: /Rotate now/ }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Rotated orders to version 3"));
  expect(fake.rotateKmsKey).toHaveBeenCalledWith("k1");
  fireEvent.mouseDown(screen.getByRole("tab", { name: /Versions/ }));
  // Retiring v1 sets the oldest accepted version to 2, after a second click.
  fireEvent.click(screen.getByRole("button", { name: "Retire" }));
  fireEvent.click(await screen.findByRole("button", { name: "Retire" }));
  await waitFor(() => expect(fake.updateKmsKey).toHaveBeenCalledWith("k1", { min_version: 2 }));
});

test("an agent's page lists every key it may use, and offers to allow what it was refused", async () => {
  const say = vi.fn();
  render(<LiveClients sub="ci" say={say} />);
  expect(await screen.findByRole("checkbox", { name: "ci may encrypt with orders" })).toBeTruthy();
  expect(screen.getByRole("checkbox", { name: "ci may sign with releases" })).toBeTruthy();
  fireEvent.click(await screen.findByRole("button", { name: "Allow decrypt on orders" }));
  await waitFor(() => expect(fake.changeKmsGrant).toHaveBeenLastCalledWith("k1", "g1", ["encrypt", "decrypt"]));
});

test("the clients list is the workspace's agents with how many keys each may use", async () => {
  render(<LiveClients say={vi.fn()} />);
  expect(await screen.findByText("1 key")).toBeTruthy();
  expect(screen.getByText("No keys")).toBeTruthy();
});

test("activity reads the ledger's KMS events, refusals with their reason", async () => {
  render(<LiveActivity say={vi.fn()} />);
  expect(await screen.findByText("The agent's access does not include this operation")).toBeTruthy();
  expect(fake.kmsEvents).toHaveBeenCalledWith(null);
});

test("settings change the workspace's KMS defaults, and plan usage is not there", async () => {
  const say = vi.fn();
  render(<LiveSettings say={say} />);
  const rotation = await screen.findByRole("combobox", { name: "Default rotation" });
  expect(rotation.textContent).toContain("Every 90 days");
  expect(screen.getByRole("combobox", { name: "Default deletion wait" }).textContent).toContain("30 days");
  expect(screen.queryByText("Plan usage")).toBeNull();
  expect(screen.queryByRole("meter", { name: "Operations this month" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull();
  fireEvent.click(rotation);
  fireEvent.click(await screen.findByRole("option", { name: "Manual only" }));
  fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Saved the KMS defaults"));
  expect(fake.setKmsDefaults).toHaveBeenCalledWith({ rotation_days: 0, deletion_days: 30 });
  expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull();
});

test("a new key starts with the workspace's default rotation", async () => {
  fake.kmsDefaults.mockResolvedValueOnce({ rotation_days: null, deletion_days: 14 });
  fake.createKmsKey.mockClear();
  const say = vi.fn();
  render(<LiveKeys say={say} />);
  fireEvent.click(await screen.findByRole("button", { name: /Create key/ }));
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Rotation" }).textContent).toContain("Manual only"));
  fireEvent.change(screen.getByPlaceholderText("order-data"), { target: { value: "manual" } });
  fireEvent.submit(screen.getByRole("form", { name: "Create key" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Created manual"));
  // Manual only is sent as 0: a key made without a rotation would take the workspace's default.
  expect(fake.createKmsKey).toHaveBeenCalledWith("acme-api", { name: "manual", spec: "aes-256-gcm", rotation_days: 0 });
});

test("a key's activity tab lists only that key's events", async () => {
  render(<LiveKeys sub="k1" say={vi.fn()} />);
  fireEvent.mouseDown(await screen.findByRole("tab", { name: /Activity/ }));
  expect(await screen.findByText("The agent's access does not include this operation")).toBeTruthy();
});

test("a signing key's page copies its public key and says what rotating does to signatures", async () => {
  fake.getKmsKey.mockResolvedValueOnce(signing);
  fake.listKmsKeyVersions.mockResolvedValueOnce([
    { version: 2, has_public_key: true, retired: false, created_at: "2026-12-01T00:00:00Z" },
  ] as never);
  render(<LiveKeys sub="k2" say={vi.fn()} />);
  expect(await screen.findByRole("button", { name: "Copy the public key of version 2" })).toBeTruthy();
  expect(fake.kmsPublicKey).toHaveBeenCalledWith("k2", 2);
  expect(screen.getByText(/Signatures made with older versions can still be verified/)).toBeTruthy();
});

test("who does not manage the project reads its keys and is offered no change", async () => {
  setPermissions([]);
  setManagedProjects([]);
  const { unmount } = render(<LiveKeys say={vi.fn()} />);
  expect(await screen.findByText("orders")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Create key/ })).toBeNull();
  unmount();
  render(<LiveKeys sub="k1" say={vi.fn()} />);
  expect(await screen.findByText("Key id")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Rotate now|Schedule deletion/ })).toBeNull();
  setPermissions(null);
  setManagedProjects(null);
});

test("a key reads as unused only when the log read reaches back the whole two weeks", async () => {
  render(<LiveKeys say={vi.fn()} />);
  expect((await screen.findAllByText("Not used in 14 days")).length).toBeGreaterThan(0);
  cleanup();
  const page = await fake.kmsEvents();
  const events = page.events.map((e) => ({ ...e, at: new Date().toISOString() }));
  fake.kmsEvents.mockResolvedValueOnce({ events, next: "older" } as never);
  render(<LiveKeys say={vi.fn()} />);
  await screen.findByText("orders");
  await waitFor(() => expect(screen.queryByText("Not used in 14 days")).toBeNull());
  expect(document.body.textContent).not.toContain("Used never");
});
