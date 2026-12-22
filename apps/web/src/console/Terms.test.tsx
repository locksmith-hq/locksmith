import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { TermsPage, type TermsState } from "./Terms";

const fresh: TermsState = { version: "2027-02-01", url: "https://www.withlocksmith.com/terms/", accepted: false };

test("accepting needs the box ticked, then records the version on show", async () => {
  const accept = vi.fn(async () => ({}));
  const done = vi.fn();
  render(<TermsPage terms={fresh} accept={accept} done={done} signOut={vi.fn()} />);
  expect(screen.getByRole("heading", { name: "Terms of service" })).toBeTruthy();
  expect(screen.getByRole("link", { name: /Terms of service/ }).getAttribute("href")).toBe(fresh.url);
  const go = screen.getByRole("button", { name: "Accept and continue" });
  expect((go as HTMLButtonElement).disabled).toBe(true);
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(go);
  await waitFor(() => expect(done).toHaveBeenCalled());
  expect(accept).toHaveBeenCalledWith("2027-02-01");
});

test("new terms say they changed, and a version that moved on asks for a reload", async () => {
  const accept = vi.fn(async () => Promise.reject(Object.assign(new Error("conflict"), { status: 409 })));
  const done = vi.fn();
  render(
    <TermsPage
      terms={{ ...fresh, accepted_version: "2026-12-01", accepted_at: "2026-12-01T10:00:00Z" }}
      accept={accept}
      done={done}
      signOut={vi.fn()}
    />,
  );
  expect(screen.getByRole("heading", { name: "Our terms have changed" })).toBeTruthy();
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: "Accept and continue" }));
  expect(await screen.findByText(/Reload the page/)).toBeTruthy();
  expect(done).not.toHaveBeenCalled();
});
