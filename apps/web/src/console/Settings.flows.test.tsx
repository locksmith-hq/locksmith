// Workspace settings: the name, the icon and how users sign in, each saved through the API and put back when refused.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";

const { api, warn } = vi.hoisted(() => ({
  api: {
    renameOrg: vi.fn(),
    setSignInRules: vi.fn(),
    setIcon: vi.fn(),
    deleteOrg: vi.fn(),
    currentSecretCount: vi.fn(),
  },
  warn: vi.fn(),
}));
type Call = (r: typeof api) => Promise<unknown>;
vi.mock("./live", async (original) => ({
  ...(await original<object>()),
  isLive: () => true,
  currentSecretCount: () => api.currentSecretCount(),
  send: (call: Call) => call(api),
  write: (call: Call, done: (x: unknown) => void, fail: (m: string) => void) =>
    call(api).then(done, (e: Error) => fail(e.message)),
}));
vi.mock("./kit", async (original) => ({ ...(await original<object>()), warn }));
const { Settings } = await import("./Settings");
const seed = await import("./data");

let say: ReturnType<typeof vi.fn<(note: string) => void>>;
let user: ReturnType<typeof userEvent.setup>;
const rules = { ...seed.signInRules };
beforeEach(() => {
  vi.resetAllMocks();
  for (const f of Object.values(api)) f.mockResolvedValue(undefined);
  Object.assign(seed.signInRules, rules, { allow_password: true, allow_google: true, allow_github: true });
  say = vi.fn();
  user = userEvent.setup({ pointerEventsCheck: 0, applyAccept: false });
});
const workspace = (more: object = {}) =>
  ({ name: "Acme", region: "eu-west-1", ...more }) as unknown as Parameters<typeof Settings>[0]["ws"];
const upload = (type: string, size: number) =>
  user.upload(screen.getByLabelText("Upload a workspace icon"), new File([new Uint8Array(size)], "logo", { type }));

test("renaming saves the trimmed name only, and Discard puts back the saved one", async () => {
  const ws = workspace();
  render(<Settings ws={ws} say={say} />);
  const name = screen.getByLabelText("Name");
  await user.type(name, " Labs ");
  await user.click(screen.getByRole("button", { name: "Discard" }));
  expect(name).toHaveValue("Acme");
  await user.type(name, " Labs ");
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Settings saved"));
  expect(api.renameOrg).toHaveBeenCalledExactlyOnceWith("Acme Labs");
  expect(api.setSignInRules).not.toHaveBeenCalled();
  expect(ws.name).toBe("Acme Labs");
});

test("an icon of the wrong type or size is refused before it is sent; a good one is saved and removed", async () => {
  const ws = workspace();
  const { rerender } = render(<Settings ws={ws} say={say} />);
  await upload("text/plain", 10);
  expect(screen.getByRole("alert")).toHaveTextContent("Use a PNG, JPG, SVG or WebP image.");
  await upload("image/png", 64 * 1024 + 1);
  expect(screen.getByRole("alert")).toHaveTextContent("The image is over 64 KB.");
  expect(api.setIcon).not.toHaveBeenCalled();
  await upload("image/png", 10);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Workspace icon updated"));
  expect(ws.icon).toMatch(/^data:image\/png;base64,/);
  rerender(<Settings ws={ws} say={say} />);
  api.setIcon.mockRejectedValueOnce(new Error("Admins only"));
  await user.click(screen.getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(warn).toHaveBeenCalledWith("Admins only"));
  expect(ws.icon).toBeDefined();
  await user.click(screen.getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("Workspace icon removed"));
  expect(ws.icon).toBeUndefined();
});

test("a refused save of the sign-in rules says why and leaves the rules as they were", async () => {
  render(<Settings tab="sign-in" ws={workspace()} say={say} />);
  const github = screen.getByRole("switch", { name: /GitHub/ });
  await user.click(github);
  api.setSignInRules.mockRejectedValueOnce(new Error("You sign in with GitHub"));
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(warn).toHaveBeenCalledWith("You sign in with GitHub"));
  expect(seed.signInRules.allow_github).toBe(true);
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Settings saved"));
  expect(api.setSignInRules).toHaveBeenLastCalledWith(expect.objectContaining({ allow_github: false }));
  expect(seed.signInRules.allow_github).toBe(false);
});

test("deleting the workspace says how many secrets go with it, needs its name, and a refusal is shown", async () => {
  api.currentSecretCount.mockResolvedValue(3);
  api.deleteOrg.mockRejectedValue(new Error("Enter a code first."));
  render(<Settings ws={workspace()} say={say} canDelete />);
  await user.click(screen.getByRole("button", { name: "Delete Acme" }));
  const dialog = within(await screen.findByRole("alertdialog"));
  expect(await dialog.findByText(/It holds 3 secrets/)).toBeInTheDocument();
  expect(dialog.getByRole("button", { name: "Delete Acme" })).toBeDisabled();
  await user.type(dialog.getByRole("textbox"), "Acme");
  await user.click(dialog.getByRole("button", { name: "Delete Acme" }));
  await waitFor(() => expect(warn).toHaveBeenCalledWith("Enter a code first."));
  expect(api.deleteOrg).toHaveBeenCalledTimes(1);
});
