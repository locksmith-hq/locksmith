// Sign-in activity: the user's own log, filtered, read a page at a time from the API, and warnings marked.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { AccountEventView } from "./live";

const { accountEvents, warn, state } = vi.hoisted(() => ({
  accountEvents: vi.fn(),
  warn: vi.fn(),
  state: { live: true },
}));
vi.mock("./live", () => ({ accountEvents, isLive: () => state.live }));
vi.mock("./kit", () => ({ warn }));
const { AccountActivity } = await import("./AccountActivity");

const event = (seq: number, kind: string, more: Partial<AccountEventView> = {}): AccountEventView => ({
  seq,
  at: "2026-12-20T10:00:00Z",
  kind,
  outcome: "ok",
  actor: "user:usr_1",
  attrs: {},
  digest: "",
  ...more,
});
const rows = () =>
  screen
    .getAllByRole("row")
    .slice(1)
    .map((r) =>
      within(r)
        .getAllByRole("cell")
        .slice(1)
        .map((c) => c.textContent),
    );
const show = async (filter: string) => {
  const user = userEvent.setup({ pointerEventsCheck: 0 });
  await user.click(screen.getByRole("combobox", { name: "Show" }));
  await user.click(await screen.findByRole("option", { name: filter }));
};

beforeEach(() => {
  vi.clearAllMocks();
  state.live = true;
});

test("each event says what happened, through what, and whether it was refused", async () => {
  accountEvents.mockResolvedValue({
    next: null,
    items: [
      event(5, "auth.sign_in", { attrs: { method: { code: "github" } } }),
      event(4, "auth.verify_failed", { outcome: "denied", attrs: { issuer: { host: "accounts.example" } } }),
      event(3, "security.alert", { actor: "service:security" }),
      event(2, "auth.email_code.switched", { actor: "service:operator" }),
      event(1, "auth.new_kind", { attrs: { method: { code: "password" } } }),
    ],
  });
  render(<AccountActivity />);
  await screen.findByText("Signed in");
  expect(rows()).toEqual([
    ["Signed in", "GitHub", "OK"],
    ["Sign-in refused", "accounts.example", "Refused"],
    ["Repeated wrong codes", "Security watch", "Alert"],
    ["2FA turned on or off", "By whoever runs this Locksmith", "OK"],
    // A kind newer than this console still shows, by its own name.
    ["auth.new_kind", "Password", "OK"],
  ]);
  await show("Refused and alerts");
  expect(rows().map((r) => r[0])).toEqual(["Sign-in refused", "Repeated wrong codes"]);
  await show("Two-factor authentication");
  expect(rows().map((r) => r[0])).toEqual(["2FA turned on or off"]);
});

test("older events are added below, and a failed read keeps what is shown", async () => {
  accountEvents.mockResolvedValueOnce({ next: "c1", items: [event(9, "auth.sign_in")] });
  render(<AccountActivity />);
  const older = await screen.findByRole("button", { name: "Show older" });
  accountEvents.mockRejectedValueOnce(new Error("HTTP 503"));
  await userEvent.click(older);
  await waitFor(() => expect(warn).toHaveBeenCalledWith("HTTP 503"));
  expect(rows()).toHaveLength(1);
  accountEvents.mockResolvedValueOnce({ next: null, items: [event(8, "auth.sign_out")] });
  await userEvent.click(older);
  expect(await screen.findByText("Signed out")).toBeInTheDocument();
  expect(accountEvents).toHaveBeenLastCalledWith("c1");
  expect(rows()).toHaveLength(2);
  expect(screen.queryByRole("button", { name: "Show older" })).toBeNull();
});

test("without a control plane the page shows samples and asks nothing", async () => {
  state.live = false;
  render(<AccountActivity />);
  await show("Sign-ins and sign-outs");
  expect(new Set(rows().map((r) => r[0]))).toEqual(new Set(["Signed in", "Signed out"]));
  expect(accountEvents).not.toHaveBeenCalled();
});
