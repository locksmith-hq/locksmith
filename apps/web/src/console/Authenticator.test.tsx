import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { AuthenticatorRow } from "./Authenticator";
import type { CodeStatus } from "./EmailCode";

const off: CodeStatus = { proven: true, ask_every_sign_in: false, can_send: true, can_add_authenticator: true };
const on: CodeStatus = { ...off, ask_every_sign_in: true, authenticator: true, recovery_codes_left: 10 };
const api = vi.hoisted(() => ({
  status: vi.fn(),
  startAuthenticator: vi.fn(),
  confirmAuthenticator: vi.fn(),
  removeAuthenticator: vi.fn(),
}));
vi.mock("./live", () => ({
  signInCodes: () => ({ status: api.status }),
  send: (call: (r: typeof api) => Promise<unknown>) => call(api),
}));

beforeEach(() => {
  api.status.mockReset().mockResolvedValue(off);
  api.startAuthenticator.mockReset().mockResolvedValue({
    setup_key: "JBSWY3DPEHPK3PXP",
    otpauth_uri: "otpauth://totp/Locksmith:ana?secret=JBSWY3DPEHPK3PXP&issuer=Locksmith",
  });
  api.confirmAuthenticator.mockReset().mockResolvedValue({ recovery_codes: ["AAAA-BBBB", "CCCC-DDDD"] });
  api.removeAuthenticator.mockReset().mockResolvedValue({ ...off, ask_every_sign_in: true });
});

test("set up: the QR code and key, the first code, then the recovery codes", async () => {
  const [say, asks] = [vi.fn(), vi.fn()];
  render(<AuthenticatorRow say={say} asks={asks} />);
  fireEvent.click(await screen.findByRole("button", { name: "Set up" }));
  expect(await screen.findByRole("img", { name: /QR code/ })).toBeTruthy();
  expect(screen.getByLabelText("Setup key").textContent).toBe("JBSW Y3DP EHPK 3PXP");
  api.status.mockResolvedValue(on);
  fireEvent.change(screen.getByLabelText("Code from the app"), { target: { value: "123456" } });
  expect(await screen.findByText("AAAA-BBBB")).toBeTruthy();
  expect(api.confirmAuthenticator).toHaveBeenCalledWith("123456");
  expect(asks).toHaveBeenCalledWith(true);
  // Shown once: Escape does not close it.
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
  expect(screen.getByText("CCCC-DDDD")).toBeTruthy();
  // The codes stay out of Session Replay.
  expect(screen.getByText("AAAA-BBBB").closest("[data-sentry-block]")).toBeTruthy();
  fireEvent.click(screen.getByRole("checkbox", { name: "I stored them somewhere safe" }));
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
  await waitFor(() => expect(screen.queryByText("AAAA-BBBB")).toBeNull());
  expect(await screen.findByText(/10 recovery codes left/)).toBeTruthy();
});

test("a wrong first code says so and stays open", async () => {
  api.confirmAuthenticator.mockRejectedValue(new Error("That code is not right."));
  render(<AuthenticatorRow say={vi.fn()} asks={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Set up" }));
  fireEvent.change(await screen.findByLabelText("Code from the app"), { target: { value: "000000" } });
  expect(await screen.findByText("That code is not right.")).toBeTruthy();
  expect(screen.getByRole("img", { name: /QR code/ })).toBeTruthy();
});

test("remove asks first, and goes back to codes by email", async () => {
  api.status.mockResolvedValue(on);
  const say = vi.fn();
  render(<AuthenticatorRow say={say} asks={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
  expect(screen.getByText(/Codes come by email again/)).toBeTruthy();
  expect(api.removeAuthenticator).not.toHaveBeenCalled();
  fireEvent.click(screen.getAllByRole("button", { name: "Remove" }).at(-1)!);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Authenticator app removed"));
  expect(await screen.findByRole("button", { name: "Set up" })).toBeTruthy();
});

test("a server that cannot keep an authenticator shows no row", async () => {
  api.status.mockResolvedValue({ ...off, can_add_authenticator: false });
  const { container } = render(<AuthenticatorRow say={vi.fn()} asks={vi.fn()} />);
  await waitFor(() => expect(api.status).toHaveBeenCalled());
  expect(container.textContent).toBe("");
});
