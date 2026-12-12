import { render, screen } from "@testing-library/react";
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
  const { container } = render(<Keys say={vi.fn()} />);
  const types = [...container.querySelectorAll("tbody tr td:nth-child(2) > div > span:first-child")].map((x) =>
    x.childNodes[0]?.textContent?.trim(),
  );
  expect(types.length).toBeGreaterThan(0);
  for (const t of types) expect(SPECS.map((s) => s.name)).toContain(t);
  expect(screen.getAllByText("Quantum-safe").length).toBeGreaterThan(0);
  expect(screen.getByText("Not quantum-safe")).toBeTruthy();
  expect(container.textContent).not.toMatch(/ECDSA|RSA/);
});
