import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { ImportSecrets } from "./ImportSecrets";

const existing = new Map([
  ["EXISTING", { id: "sec_1", version: 3 }],
  ["AWS_DEPLOY", { id: "sec_2", version: 0, cloudRole: true }],
]);

function open(onImported = vi.fn(), onClose = vi.fn()) {
  render(<ImportSecrets open onClose={onClose} project="web" env="dev" existing={existing} onImported={onImported} />);
  return { onImported, onClose };
}

test("pasted lines are reviewed, then only new secrets are imported by default", async () => {
  const { onImported, onClose } = open();
  const box = screen.getByLabelText("Paste") as HTMLTextAreaElement;
  fireEvent.change(box, { target: { value: "api-key=abc\nEXISTING=new\nEMPTY=\nnot a line" } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  // The pasted text is cleared as soon as it is read.
  expect(box.value).toBe("");
  expect(screen.getByText("API_KEY")).toBeTruthy();
  expect(screen.getByText("from api-key")).toBeTruthy();
  expect(screen.getByText("Already exists")).toBeTruthy();
  expect(screen.getByText("Line 4 is not KEY=value, so it was skipped.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Import 1 secret" }));
  await waitFor(() => expect(onImported).toHaveBeenCalled());
  expect(onImported.mock.calls[0]![0]).toEqual([{ name: "API_KEY", id: undefined, version: 1, isNew: true }]);
  expect(onClose).toHaveBeenCalled();
});

test("replacing existing secrets adds a new version", async () => {
  const { onImported } = open();
  fireEvent.change(screen.getByLabelText("Paste"), { target: { value: '{"EXISTING":"v4"}' } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  fireEvent.click(screen.getByRole("switch"));
  expect(screen.getByText("New version")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Import 1 secret" }));
  await waitFor(() => expect(onImported).toHaveBeenCalled());
  expect(onImported.mock.calls[0]![0]).toEqual([{ name: "EXISTING", id: "sec_1", version: 4, isNew: false }]);
});

test("an AWS role's name is skipped, also when existing secrets are replaced", async () => {
  const { onImported } = open();
  fireEvent.change(screen.getByLabelText("Paste"), { target: { value: "EXISTING=v4\nAWS_DEPLOY=x" } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  fireEvent.click(screen.getByRole("switch"));
  expect(screen.getByText("Cloud role, has no value")).toBeTruthy();
  expect(screen.getByText("1 to import, 1 skipped.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Import 1 secret" }));
  await waitFor(() => expect(onImported).toHaveBeenCalled());
  expect(onImported.mock.calls[0]![0]).toEqual([{ name: "EXISTING", id: "sec_1", version: 4, isNew: false }]);
});

test("text that holds nothing says what to paste", () => {
  open();
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  expect(screen.getByText("Nothing to import: paste KEY=value lines, JSON or YAML.")).toBeTruthy();
});
