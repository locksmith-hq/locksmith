import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { DAY, NOW } from "../kit";
import { useSecrets } from "./gateway-data";
import { pages } from "./lobby";

afterEach(cleanup);

const Overview = pages["secrets-lobby/overview"]!;

test("an old secret asks for a new version, and an old AWS role does not", () => {
  const before = useSecrets.get();
  const old = { ...before[0]!, version: 1, updated: NOW - 200 * DAY, lastUsed: NOW, grants: [] };
  useSecrets.set(() => [
    { ...old, id: "sec_old", name: "OLD_KEY" },
    { ...old, id: "sec_role", name: "AWS_DEPLOY", version: 0, cloudRole: true },
  ]);
  render(<Overview say={() => {}} />);
  expect(screen.getByText("OLD_KEY")).toBeTruthy();
  expect(screen.getByText(/Add a new version/)).toBeTruthy();
  expect(screen.queryByText("AWS_DEPLOY")).toBeNull();
  useSecrets.set(() => before);
});
