import { render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { AuthService } from "./auth";
import { SignIn } from "./SignIn";

const auth = (): AuthService => ({
  providers: ["email"],
  start: vi.fn(async () => {}),
  signIn: vi.fn(async () => {}),
  signUp: vi.fn(async () => {}),
  singleSignOn: vi.fn(async () => true),
  signOut: vi.fn(async () => {}),
  token: () => undefined,
  getState: () => ({ status: "signed-out" }) as unknown as ReturnType<AuthService["getState"]>,
  subscribe: () => () => {},
});

afterEach(() => {
  location.hash = "";
});

test("an invite the workspace takes only through single sign-on offers only that (self-host trial 18)", () => {
  location.hash = "#/invite/abc-123";
  render(<SignIn auth={auth()} invite={{ email: "mia@acme.test", workspace: "Acme", ssoOnly: true }} />);
  expect(screen.getByRole("button", { name: /Continue with single sign-on/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Create an account/ })).toBeNull();
  expect(screen.queryByRole("button", { name: /Continue with email/ })).toBeNull();
});

test("any other invite still offers an account and every way to sign in", () => {
  location.hash = "#/invite/abc-123";
  render(<SignIn auth={auth()} invite={{ email: "mia@acme.test", workspace: "Acme" }} />);
  expect(screen.getByRole("button", { name: /Create an account/ })).toBeTruthy();
  expect(screen.getByRole("button", { name: /Continue with email/ })).toBeTruthy();
});
