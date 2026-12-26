import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { ExportRequest } from "./ExportRequest";
import type { WorkspaceExportView } from "./live";

const waiting: WorkspaceExportView = {
  id: "wex_1",
  code: "K7QF-2MXD",
  state: "waiting",
  item_count: 12,
  created_at: "2026-12-25T10:00:00Z",
  expires_at: "2026-12-25T10:10:00Z",
};
const api = vi.hoisted(() => ({ workspaceExport: vi.fn(), decideWorkspaceExport: vi.fn() }));
const place = vi.hoisted(() => vi.fn());
vi.mock("./live", () => ({
  isLive: () => true,
  openWorkspace: place,
  send: (call: (r: typeof api) => Promise<unknown>) => call(api),
}));

beforeEach(() => {
  place.mockReset().mockReturnValue("open");
  api.workspaceExport.mockReset().mockResolvedValue(waiting);
  api.decideWorkspaceExport
    .mockReset()
    .mockImplementation(async (_: string, yes: boolean) => ({ ...waiting, state: yes ? "approved" : "denied" }));
});
const page = () => render(<ExportRequest org="org_1" id="wex_1" workspace="Acme" />);

test("shows the command's code, what leaves and where it will be readable, then approves", async () => {
  page();
  expect((await screen.findByLabelText("Code")).textContent).toBe("K7QF-2MXD");
  expect(screen.getByText(/^12, from every project/)).toBeTruthy();
  expect(screen.getByText("Acme")).toBeTruthy();
  expect(screen.getByText(/AI agent there/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Approve export" }));
  expect(await screen.findByText("Export approved")).toBeTruthy();
  expect(api.decideWorkspaceExport).toHaveBeenCalledWith("wex_1", true);
  expect(screen.queryByRole("button")).toBeNull();
});

test("denies, and a refused approval keeps the request with the reason", async () => {
  api.decideWorkspaceExport.mockRejectedValueOnce(new Error("Only the user who asked can approve it."));
  page();
  fireEvent.click(await screen.findByRole("button", { name: "Approve export" }));
  expect(await screen.findByText(/^Only the user who asked/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Decline" }));
  expect(await screen.findByText("Export declined")).toBeTruthy();
  expect(api.decideWorkspaceExport).toHaveBeenLastCalledWith("wex_1", false);
});

test("an export that ended or can't be read offers nothing to approve", async () => {
  api.workspaceExport.mockResolvedValueOnce({ ...waiting, state: "expired" });
  const { unmount } = page();
  expect(await screen.findByText("Export expired")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  unmount();
  api.workspaceExport.mockRejectedValueOnce(new Error("Not found."));
  page();
  expect((await screen.findByRole("alert")).textContent).toContain("Not found.");
  expect(screen.queryByRole("button")).toBeNull();
});

test("an export of another workspace is not read here; the user can open that workspace", async () => {
  place.mockReturnValue("other");
  const { unmount } = page();
  fireEvent.click(await screen.findByRole("button", { name: "Open the workspace" }));
  await waitFor(() => expect(place).toHaveBeenCalledWith("org_1", true));
  unmount();
  place.mockReturnValue("none");
  page();
  expect(await screen.findByText(/Sign in as the user who ran the command/)).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(api.workspaceExport).not.toHaveBeenCalled();
});
