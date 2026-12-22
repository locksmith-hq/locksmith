import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { Modal, ModalClose, ModalTitle } from "./Modal";

afterEach(cleanup);

const open = (unsaved: boolean) => {
  const onClose = vi.fn();
  render(
    <Modal onClose={onClose} unsaved={unsaved}>
      <ModalTitle>Form</ModalTitle>
      <ModalClose>Cancel</ModalClose>
    </Modal>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  return onClose;
};

test("Cancel closes an untouched form at once", () => {
  expect(open(false)).toHaveBeenCalledOnce();
});

test("Cancel asks before a filled-in form is thrown away", () => {
  const onClose = open(true);
  expect(onClose).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Discard" }));
  expect(onClose).toHaveBeenCalledOnce();
});
