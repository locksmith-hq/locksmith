// The certificates overview (self-host trial 6): the key and issuer cards say why they are empty, and "Issue
// certificate" says why it is off.
import { render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { usePki } from "./certs-data";
import { pages } from "./certs";

const Overview = pages["certs/overview"]!;
const sample = usePki.get();
afterEach(() => usePki.set(sample));

test("with only revoked certificates the key and issuer cards say nothing is in use", () => {
  usePki.set({
    ...sample,
    certificates: sample.certificates.map((c) => ({ ...c, revoked_at: c.revoked_at ?? "2026-12-01T00:00:00Z" })),
  });
  render(<Overview say={vi.fn()} />);
  expect(screen.getByRole("region", { name: "Keys in use" }).textContent).toContain("No certificate is in use.");
  expect(screen.getByRole("region", { name: "Issued by" }).textContent).toContain(
    "No authority has a certificate in use.",
  );
});

test("with no authority, Issue certificate is off and links to making one", () => {
  usePki.set({ state: "ready", authorities: [], certificates: [] });
  render(<Overview say={vi.fn()} />);
  const issue = screen.getAllByRole("button", { name: "Issue certificate" })[0]!;
  expect((issue as HTMLButtonElement).disabled).toBe(true);
  const why = document.getElementById(issue.getAttribute("aria-describedby")!);
  expect(why?.textContent).toBe("Make an authority first");
  expect(screen.getAllByRole("link", { name: "Make an authority first" })[0]!.getAttribute("href")).toBe(
    "#/app/certs/authorities",
  );
});

test("with authorities that cannot sign, Issue certificate says why", () => {
  usePki.set({
    ...sample,
    authorities: sample.authorities.map((a) => ({ ...a, status: "disabled" as const })),
  });
  render(<Overview say={vi.fn()} />);
  expect(screen.getByText("No authority is active to sign it")).toBeTruthy();
});

test("with no certificates and no authority that can sign, the empty state offers no live Issue button", () => {
  usePki.set({
    state: "ready",
    certificates: [],
    authorities: sample.authorities.map((a) => ({ ...a, status: "disabled" as const })),
  });
  render(<Overview say={vi.fn()} />);
  for (const b of screen.getAllByRole("button", { name: "Issue certificate" }))
    expect((b as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getAllByText("No authority is active to sign it").length).toBe(2);
});
