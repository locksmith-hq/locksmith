import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";

vi.mock("../live", () => ({
  send: vi.fn(),
  isLive: () => false,
  agentNames: () => [],
  refName: (ref: string) => ref,
}));

const { pages } = await import("./kms");
const { SPECS } = await import("./kms-live-data");

test("sample keys use only key types the KMS makes, and say which are quantum-safe", () => {
  const Keys = pages["keys/keys"]!;
  render(<Keys say={vi.fn()} />);
  // Ten keys on the first page, the rest on the next.
  const table = screen.getByRole("table");
  const types = [...table.querySelectorAll("tbody tr td:nth-child(2) .kms-type > span:first-child")].map((x) =>
    x.childNodes[0]?.textContent?.trim(),
  );
  expect(types.length).toBe(10);
  for (const t of types) expect(SPECS.map((s) => s.name)).toContain(t);
  expect(within(table).getAllByText("Quantum-safe").length).toBeGreaterThan(0);
  expect(within(table).getAllByText("Not quantum-safe").length).toBeGreaterThan(0);
  expect(document.body.textContent).not.toMatch(/ECDSA|RSA/);
});

test("the sample is rich enough to page, and its filters narrow the keys", () => {
  const Keys = pages["keys/keys"]!;
  render(<Keys say={vi.fn()} />);
  expect(screen.getByText(/^1–10 of 1\d keys$/)).toBeTruthy();
  fireEvent.change(screen.getByRole("searchbox", { name: "Search keys" }), { target: { value: "ed25519" } });
  const names = [...screen.getByRole("table").querySelectorAll("tbody .kms-name")].map((x) => x.textContent);
  expect(names).toEqual(["invoice-signing", "mobile-attestation", "old-license-signing"]);
  // Three keys fit on one page, so the pager goes.
  expect(screen.queryByText(/^\d+–\d+ of/)).toBeNull();
});

test("the sample activity pages through more than two pages of entries", () => {
  const Activity = pages["keys/activity"]!;
  render(<Activity say={vi.fn()} />);
  const count = screen.getByText(/^1–10 of [\d,]+ events$/).textContent!;
  expect(Number(count.split(" of ")[1]!.split(" ")[0]!.replace(",", ""))).toBeGreaterThan(25);
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(screen.getByText(/^11–20 of/)).toBeTruthy();
});

test("a sample key opens on its overview, with its clients a tab away", () => {
  const Keys = pages["keys/keys"]!;
  render(<Keys sub="customer-data" say={vi.fn()} />);
  expect(screen.getByRole("region", { name: "Turn off or delete" })).toBeTruthy();
  fireEvent.mouseDown(screen.getByRole("tab", { name: /Access/ }));
  expect(screen.getByRole("checkbox", { name: "checkout-api may encrypt with customer-data" })).toBeTruthy();
});
