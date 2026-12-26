import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { WorkspaceLink } from "./WorkspaceLink";

const live = vi.hoisted(() => ({ isLive: () => true, openWorkspace: vi.fn(), rememberOrg: vi.fn() }));
vi.mock("./live", () => live);

beforeEach(() => {
  live.openWorkspace.mockReset();
  live.rememberOrg.mockReset();
  location.hash = "#/workspace/org_2/billing";
});
afterEach(cleanup);
const link = () => render(<WorkspaceLink org="org_2" page={["billing"]} />);

test("on the workspace it names, a link opens the page and later reloads stay there", () => {
  live.openWorkspace.mockReturnValue("open");
  link();
  expect(location.hash).toBe("#/billing");
  expect(live.rememberOrg).toHaveBeenCalledWith("org_2");
});

test("another workspace of the user is opened first, at the same address", () => {
  live.openWorkspace.mockReturnValue("other");
  link();
  expect(live.openWorkspace).toHaveBeenLastCalledWith("org_2", true);
  expect(location.hash).toBe("#/workspace/org_2/billing");
});

test("a workspace the user is not in opens nothing, never the page of the one on screen", () => {
  live.openWorkspace.mockReturnValue("none");
  link();
  expect(screen.getByText("This link is for another workspace")).toBeTruthy();
  expect(location.hash).toBe("#/workspace/org_2/billing");
  expect(live.rememberOrg).not.toHaveBeenCalled();
});
