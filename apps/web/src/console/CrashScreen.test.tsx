import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "@locksmith/browser-telemetry";
import { Secret } from "@locksmith-hq/ui/secret";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { CrashScreen } from "./CrashScreen";

function Thrower(): never {
  throw new Error("render failed");
}

describe("the root error boundary", () => {
  it("shows the calm crash screen instead of a blank page", () => {
    vi.spyOn(console, "error").mockImplementation(() => {}); // React logs the caught error
    render(
      <ErrorBoundary fallback={<CrashScreen />}>
        <Thrower />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("This page stopped working");
    expect(screen.getByRole("button", { name: "Reload the page" })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("render failed");
    vi.restoreAllMocks();
  });
});

describe("secret values in Session Replay", () => {
  // Built at run time, so no secret scanner reads it as a key.
  const value = "lsk_" + "replay".repeat(6);
  const attributes = (root: Element) =>
    [root, ...root.querySelectorAll("*")].flatMap((el) => [...el.attributes].map((a) => a.value));

  it("blocks a revealed secret and never puts it in an attribute", () => {
    const { container } = render(<Secret value={value} label="token" defaultRevealed />);
    expect(screen.getByText(value).closest("[data-sentry-block]")).not.toBeNull();
    expect(attributes(container).join(" ")).not.toContain(value);
  });

  it("blocks a password field, so its value (an input's value attribute included) is never recorded", () => {
    render(<PasswordField label="Value" defaultValue={value} />);
    expect(screen.getByLabelText("Value").closest("[data-sentry-block]")).not.toBeNull();
  });
});
