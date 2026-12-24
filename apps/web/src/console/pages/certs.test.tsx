// The certificates overview (self-host trial 6): the key and issuer cards say why they are empty, and "Issue
// certificate" says why it is off.
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { setPermissions } from "../permissions";
import { usePki } from "./certs-data";
import { pages } from "./certs";

const Overview = pages["certs/overview"]!;
const sample = usePki.get();
afterEach(() => {
  usePki.set(sample);
  setPermissions(null);
});

const pagerText = () => within(screen.getByRole("navigation", { name: /^Pages of/ })).getByRole("status").textContent;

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

test("with no authority, Issue certificate is off and its tooltip says to make one", () => {
  usePki.set({ state: "ready", authorities: [], certificates: [] });
  render(<Overview say={vi.fn()} />);
  const issue = screen.getByRole("button", { name: "Issue certificate" });
  expect((issue as HTMLButtonElement).disabled).toBe(true);
  expect(screen.queryByText("Make an authority first")).toBeNull();
  fireEvent.focus(issue.parentElement!);
  expect(screen.getByRole("tooltip").textContent).toBe("Make an authority first");
});

test("with authorities that cannot sign, Issue certificate says why", () => {
  usePki.set({
    ...sample,
    authorities: sample.authorities.map((a) => ({ ...a, status: "disabled" as const })),
  });
  render(<Overview say={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Issue certificate" }).parentElement!);
  expect(screen.getByRole("tooltip").textContent).toBe("No authority is active to sign it");
});

test("with no certificates and no authority that can sign, the empty state offers no live Issue button", () => {
  usePki.set({
    state: "ready",
    certificates: [],
    authorities: sample.authorities.map((a) => ({ ...a, status: "disabled" as const })),
  });
  render(<Overview say={vi.fn()} />);
  const buttons = screen.getAllByRole("button", { name: "Issue certificate" });
  expect(buttons.length).toBe(2);
  for (const b of buttons) expect((b as HTMLButtonElement).disabled).toBe(true);
});

test("Revoke opens a centred form with Cancel first and the reason to pick", () => {
  const Certificates = pages["certs/certificates"]!;
  const live = sample.certificates.find((c) => !c.revoked_at && Date.parse(c.not_after) > Date.now())!;
  render(<Certificates sub={live.id} say={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
  const dialog = screen.getByRole("dialog");
  const buttons = [...dialog.querySelectorAll("form button")].map((b) => b.textContent);
  expect(buttons.slice(-2)).toEqual(["Cancel", "Revoke certificate"]);
  expect(screen.getByRole("combobox", { name: "Reason" })).toBeTruthy();
});

test("the certificate list pages like the other product lists", () => {
  const Certificates = pages["certs/certificates"]!;
  render(<Certificates say={vi.fn()} />);
  expect(pagerText()).toBe(`1 to 10 of ${sample.certificates.length} certificates`);
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(pagerText()).toBe(`11 to 20 of ${sample.certificates.length} certificates`);
});

test("a user who may not manage certificates sees them without what changes them", () => {
  const own = /^(Issue certificate|New authority|New intermediate|Turn off|Revoke.*)$/;
  const buttons = () => {
    const found = Object.keys(pages).flatMap((key) =>
      [undefined, sample.authorities[0]!.id, sample.certificates[0]!.id].flatMap((sub) => {
        const Page = pages[key]!;
        const shown = render(<Page {...(sub ? { sub } : {})} say={vi.fn()} />);
        const names = screen.queryAllByRole("button", { name: own }).map((b) => b.textContent);
        shown.unmount();
        return names;
      }),
    );
    return [...new Set(found)];
  };
  expect(buttons().length).toBeGreaterThan(2);
  setPermissions(["certificates.view"]);
  expect(buttons()).toEqual([]);
});
