// Devices on User settings: what each one is called, signing one or all the others out with a fresh code, and refusals.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { DeviceView } from "./live";

const { api, warn, state } = vi.hoisted(() => ({
  api: { myDevices: vi.fn(), signOutDevice: vi.fn(), signOutOtherDevices: vi.fn() },
  warn: vi.fn(),
  state: { live: true, cookie: true },
}));
vi.mock("./live", () => ({ ...api, isLive: () => state.live }));
vi.mock("./auth", () => ({ hasCookieSession: () => state.cookie }));
vi.mock("./kit", () => ({ warn, When: ({ at }: { at: number }) => <>{new Date(at * 1000).toISOString()}</> }));
vi.mock("./stepUp", () => ({ withFreshCode: (change: () => Promise<unknown>) => change() }));
const { Devices } = await import("./Devices");

const device = (id: string, more: Partial<DeviceView> = {}): DeviceView => ({
  id,
  kind: "computer",
  browser: "Chrome",
  os: "macOS",
  current: false,
  signed_in: true,
  first_seen_at: "2026-12-01T10:00:00Z",
  last_seen_at: "2026-12-24T10:00:00Z",
  ...more,
});
const here = device("dev_1", { current: true, ip: "203.0.113.7", location: "Haifa, IL" });
const phone = device("dev_2", { kind: "phone", browser: "Safari", os: "iOS", ip: "198.51.100.4" });
const old = device("dev_3", { kind: "watch", browser: undefined, os: undefined, signed_in: false });

const cells = () =>
  screen
    .getAllByRole("row")
    .slice(1)
    .map((r) =>
      within(r)
        .getAllByRole("cell")
        .map((c) => c.textContent),
    );
const user = userEvent.setup({ pointerEventsCheck: 0 });
const say = vi.fn();
const confirm = async (name: string) =>
  user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name }));

beforeEach(() => {
  vi.clearAllMocks();
  state.live = true;
  state.cookie = true;
  api.myDevices.mockResolvedValue([here, phone, old]);
  api.signOutDevice.mockResolvedValue(undefined);
  api.signOutOtherDevices.mockResolvedValue(undefined);
});

test("each device says what it is, where it was and whether it is signed in", async () => {
  render(<Devices say={say} />);
  await screen.findByText("Safari on iOS");
  const at = "2026-12-24T10:00:00.000Z";
  expect(cells()).toEqual([
    ["Chrome on macOSThis device", "Haifa, IL203.0.113.7", at, "Signed in", ""],
    ["Safari on iOS", "198.51.100.4", at, "Signed in", "Sign out"],
    ["Unknown browser", "Unknown", at, "Signed out", "Remove"],
  ]);
});

test("signing a device out takes it off the list", async () => {
  render(<Devices say={say} />);
  await user.click(await screen.findByRole("button", { name: "Sign out Safari on iOS" }));
  expect(api.signOutDevice).not.toHaveBeenCalled();
  await confirm("Sign out");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Safari on iOS is signed out"));
  expect(api.signOutDevice).toHaveBeenCalledWith("dev_2");
  expect(cells()).toHaveLength(2);
  await user.click(screen.getByRole("button", { name: "Remove Unknown browser" }));
  await confirm("Remove device");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Unknown browser is removed"));
  expect(cells()).toHaveLength(1);
});

test("signing out the others keeps them on the list, and then there is nothing to sign out", async () => {
  render(<Devices say={say} />);
  await user.click(await screen.findByRole("button", { name: "Sign out all other devices" }));
  await confirm("Sign out");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Your other devices are signed out"));
  expect(cells().map((r) => r[3])).toEqual(["Signed in", "Signed out", "Signed out"]);
  expect(screen.queryByRole("button", { name: "Sign out all other devices" })).toBeNull();
});

test("a refused sign-out says why and shows the list as it is", async () => {
  api.signOutDevice.mockRejectedValue(new Error("Try again in a moment."));
  render(<Devices say={say} />);
  await user.click(await screen.findByRole("button", { name: "Sign out Safari on iOS" }));
  await confirm("Sign out");
  await waitFor(() => expect(warn).toHaveBeenCalledWith("Try again in a moment."));
  expect(api.myDevices).toHaveBeenCalledTimes(2);
  expect(cells()).toHaveLength(3);
  expect(say).not.toHaveBeenCalled();
});

test("a list that does not load can be tried again, and one the API does not have is not shown", async () => {
  api.myDevices.mockRejectedValueOnce(new Error("Unavailable"));
  const { unmount } = render(<Devices say={say} />);
  await user.click(await screen.findByRole("button", { name: "Try again" }));
  await screen.findByText("Safari on iOS");
  unmount();
  api.myDevices.mockRejectedValueOnce(Object.assign(new Error("Not found"), { status: 404 }));
  const { container } = render(<Devices say={say} />);
  await waitFor(() => expect(container.innerHTML).toBe(""));
});

test("a console signed in with a token has no devices to list, so it does not ask", () => {
  state.cookie = false;
  const { container } = render(<Devices say={say} />);
  expect(container.innerHTML).toBe("");
  expect(api.myDevices).not.toHaveBeenCalled();
});

test("without a control plane it works on sample data", async () => {
  state.live = false;
  state.cookie = false;
  render(<Devices say={say} />);
  await user.click(screen.getByRole("button", { name: "Sign out all other devices" }));
  await confirm("Sign out");
  await waitFor(() => expect(say).toHaveBeenCalled());
  expect(api.myDevices).not.toHaveBeenCalled();
});
