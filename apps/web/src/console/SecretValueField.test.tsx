import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { SecretValueField, secretValue, takeSecretValue } from "./SecretValueField";

afterEach(cleanup);

test("line breaks inside a value stay; one copied after a one-line key goes", () => {
  expect(secretValue("-----BEGIN KEY-----\nabc\n-----END KEY-----\n")).toBe(
    "-----BEGIN KEY-----\nabc\n-----END KEY-----\n",
  );
  expect(secretValue("one-line-key\n")).toBe("one-line-key");
  expect(secretValue("  spaces stay  ")).toBe("  spaces stay  ");
  expect(secretValue("\n")).toBe("");
});

test("the value is taken once, and the field is cleared", () => {
  render(
    <form aria-label="f">
      <SecretValueField />
    </form>,
  );
  const field = screen.getByLabelText("Value") as HTMLTextAreaElement;
  fireEvent.input(field, { target: { value: "line one\nline two" } });
  expect(screen.getByText(/2 lines, saved with its line breaks/)).toBeTruthy();
  expect(takeSecretValue(screen.getByRole("form") as HTMLFormElement)).toBe("line one\nline two");
  expect(field.value).toBe("");
});

test("a value the gateway could not relay says so before it is saved", () => {
  const { rerender } = render(<SecretValueField />);
  const typed = () => fireEvent.input(screen.getByLabelText("Value"), { target: { value: "1234567" } });
  typed();
  expect(screen.getByText(/agents cannot use it through the gateway/)).toBeTruthy();
  fireEvent.input(screen.getByLabelText("Value"), { target: { value: "12345678" } });
  expect(screen.queryByText(/agents cannot use it/)).toBeNull();
  // A value shared with a person never goes through the gateway.
  rerender(<SecretValueField relayed={false} />);
  typed();
  expect(screen.queryByText(/agents cannot use it/)).toBeNull();
});

test("it is masked until its lock is opened, and kept out of Session Replay", () => {
  render(<SecretValueField />);
  const field = screen.getByLabelText("Value");
  expect(field.closest("[data-sentry-block]")).not.toBeNull();
  const lock = screen.getByRole("button", { name: "Show value" });
  fireEvent.click(lock);
  expect(lock.getAttribute("aria-pressed")).toBe("true");
});

test("a browser that cannot draw dots draws nothing until the lock is opened", () => {
  render(<SecretValueField />);
  const field = screen.getByLabelText("Value");
  // jsdom has no `CSS.supports`, as a browser without `-webkit-text-security`.
  expect(field.style.color).toBe("transparent");
  fireEvent.click(screen.getByRole("button", { name: "Show value" }));
  expect(field.style.color).toBe("");
});
