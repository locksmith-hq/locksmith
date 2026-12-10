import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { Client } from "@locksmith/control-plane-client";
import { ForgotPasswordPage, ResetPasswordPage, passwordProblem } from "./PasswordReset";

const client = (send: Client["send"]) => ({ send }) as unknown as Client;

test("a new password needs 12 characters, typed twice the same", () => {
  expect(passwordProblem("short", "short")).toMatch(/12/);
  expect(passwordProblem("long enough pw", "long enough px")).toMatch(/not the same/);
  expect(passwordProblem("long enough pw", "long enough pw")).toBeUndefined();
});

test("the reset page sends the token and password once they are right", async () => {
  const send = vi.fn().mockResolvedValue(undefined);
  render(<ResetPasswordPage client={client(send)} token={"t".repeat(43)} />);
  const [first, second] = screen.getAllByLabelText(/New password/);
  fireEvent.change(first!, { target: { value: "correct horse battery" } });
  fireEvent.change(second!, { target: { value: "correct horse batterx" } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(await screen.findByText("The two passwords are not the same.")).toBeTruthy();
  expect(send).not.toHaveBeenCalled();
  fireEvent.change(second!, { target: { value: "correct horse battery" } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(await screen.findByRole("heading", { name: "Password changed" })).toBeTruthy();
  expect(send).toHaveBeenCalledWith("POST", "/v1/password-reset", {
    token: "t".repeat(43),
    password: "correct horse battery",
  });
});

test("a spent link says to ask for a new one", async () => {
  const send = vi.fn().mockRejectedValue(Object.assign(new Error("Not found"), { status: 404 }));
  render(<ResetPasswordPage client={client(send)} token={"t".repeat(43)} />);
  for (const field of screen.getAllByLabelText(/New password/))
    fireEvent.change(field, { target: { value: "correct horse battery" } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(await screen.findByText(/expired or was already used/)).toBeTruthy();
});

test("forgot password asks for the email and says what happens next", async () => {
  const send = vi.fn().mockResolvedValue(undefined);
  render(<ForgotPasswordPage client={client(send)} />);
  fireEvent.change(screen.getByLabelText("Email"), { target: { value: " mia@acme.test " } });
  fireEvent.click(screen.getByRole("button", { name: "Send reset link" }));
  expect(await screen.findByRole("heading", { name: "Check your email" })).toBeTruthy();
  expect(send).toHaveBeenCalledWith("POST", "/v1/password-reset/request", { email: "mia@acme.test" });
});
