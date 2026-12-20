import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { ChangeAccess, narrower } from "./ChangeAccess";

const access = {
  connection: "hcn_x",
  levels: { projects: "view", secrets: "change" },
  places: [
    { project: "p1", environment: "e1", label: "payments-api (development)", production: false },
    { project: "p1", environment: "e2", label: "payments-api (production)", production: true },
  ],
  mine: false,
};

test("offers only the same level or less", () => {
  expect(narrower("view")).toEqual(["none", "view"]);
  expect(narrower("change_only")).toEqual(["none", "change_only"]);
  expect(narrower("none")).toEqual(["none"]);
});

test("shows only the areas the app has and saves what is kept", async () => {
  const onSave = vi.fn(async () => {});
  const onClose = vi.fn();
  render(<ChangeAccess label="Claude Code" access={access} onSave={onSave} onClose={onClose} />);
  expect(screen.getByText("Projects and environments")).toBeInTheDocument();
  expect(screen.queryByText("Agent access")).toBeNull();
  expect(screen.getByText(/Only the user who authorized it can give it more/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("payments-api (production)"));
  fireEvent.click(screen.getByRole("button", { name: "Save access" }));
  await waitFor(() => expect(onClose).toHaveBeenCalled());
  expect(onSave).toHaveBeenCalledWith({ projects: "view", secrets: "change" }, [{ project: "p1", environment: "e1" }]);
});

test("an app keeps at least one environment", () => {
  render(<ChangeAccess label="Claude Code" access={access} onSave={vi.fn()} onClose={vi.fn()} />);
  fireEvent.click(screen.getByText("payments-api (development)"));
  fireEvent.click(screen.getByText("payments-api (production)"));
  expect(screen.getByRole("button", { name: "Save access" })).toBeDisabled();
  expect(screen.getByText(/disconnect it instead/)).toBeInTheDocument();
});
