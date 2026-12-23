import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { FormSteps, type FormStep } from "./FormSteps";
import { Modal, ModalTitle } from "./Modal";

const press = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
const steps: FormStep[] = [
  { name: "Details", body: <input aria-label="Name" name="name" required /> },
  { name: "Limits", body: <input aria-label="Views" name="views" required defaultValue="1" /> },
];

function open(props: Partial<Parameters<typeof FormSteps>[0]> = {}) {
  const sent = vi.fn();
  const onClose = vi.fn();
  render(
    <Modal onClose={onClose}>
      <FormSteps
        label="New thing"
        header={<ModalTitle>New thing</ModalTitle>}
        submit="Create"
        steps={steps}
        onSubmit={(e) => sent(Object.fromEntries(new FormData(e.currentTarget)))}
        {...props}
      />
    </Modal>,
  );
  return { sent, onClose };
}
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

test("a step with a missing field stays open, on that field", async () => {
  const { sent } = open();
  press("Next");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Name")));
  expect(screen.queryByRole("button", { name: "Create" })).toBeNull();
  expect(sent).not.toHaveBeenCalled();
});

test("one step shows at a time, the next takes the focus, and what was filled in is all sent at the end", () => {
  const { sent } = open();
  type("Name", "one");
  press("Next");
  expect(screen.getByLabelText("Name")).not.toBeVisible();
  expect(document.activeElement).toBe(screen.getByLabelText("Views"));
  press("Back");
  expect(screen.getByLabelText("Name")).toHaveValue("one");
  press("Next");
  press("Create");
  expect(sent).toHaveBeenCalledWith({ name: "one", views: "1" });
});

test("changing something that exists saves from any step, and opens the step that stops it", () => {
  const { sent } = open({ editing: true, submit: "Save changes" });
  type("Name", "one");
  type("Views", "");
  press("Save changes");
  expect(sent).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Views")).toBeVisible();
  type("Views", "3");
  press("Back");
  press("Save changes");
  expect(sent).toHaveBeenCalledWith({ name: "one", views: "3" });
});

test("a step's own check says what is missing only once the user tried to go on", () => {
  open({
    steps: [{ name: "Who", check: () => false, body: (tried) => (tried ? <p>Pick a user.</p> : null) }, steps[1]!],
  });
  expect(screen.queryByText("Pick a user.")).toBeNull();
  press("Next");
  expect(screen.getByText("Pick a user.")).toBeVisible();
});

test("a form with one step shows no step list, and Cancel closes it", () => {
  const { onClose } = open({ steps: [steps[0]!], error: "The name is taken" });
  expect(screen.queryByRole("list", { name: "New thing steps" })).toBeNull();
  expect(screen.getByText("The name is taken")).toBeVisible();
  press("Cancel");
  expect(onClose).toHaveBeenCalled();
});

test("nothing is sent twice while it saves", () => {
  const { sent } = open({ steps: [steps[1]!], busy: true, busyLabel: "Creating…" });
  expect(screen.getByRole("button", { name: "Creating…" })).toBeDisabled();
  fireEvent.submit(screen.getByRole("form", { name: "New thing" }));
  expect(sent).not.toHaveBeenCalled();
});

test("when steps go away and come back, the form is still on the step that stayed", () => {
  const form = (now: FormStep[]) => (
    <Modal onClose={() => {}}>
      <FormSteps
        label="New thing"
        header={<ModalTitle>New thing</ModalTitle>}
        submit="Create"
        steps={now}
        onSubmit={() => {}}
      />
    </Modal>
  );
  const { rerender } = render(form(steps));
  type("Name", "one");
  press("Next");
  rerender(form(steps.slice(0, 1)));
  expect(screen.getByLabelText("Name")).toBeVisible();
  rerender(form(steps));
  expect(screen.getByLabelText("Name")).toBeVisible();
  expect(screen.getByLabelText("Views")).not.toBeVisible();
});
