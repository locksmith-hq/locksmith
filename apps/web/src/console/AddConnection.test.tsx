import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AddConnection } from "./AddConnection";
import { sampleProviders } from "./sampleProviders";

// A typed token is sealed in the browser (live's `sealConnectionToken`); here the seal answers with a fixed ref.
const sealed = vi.hoisted(() => [] as string[]);
vi.mock("./live", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./live")>()),
  send: async (call: (r: { sealConnectionToken: (p: string, v: string) => Promise<string> }) => Promise<unknown>) =>
    call({
      sealConnectionToken: async (project, value) => {
        sealed.push(`${project}:${value}`);
        return "sealed-ref";
      },
    }),
}));

const open = (onConnect = vi.fn(async () => {})) =>
  render(
    <AddConnection providers={sampleProviders} projects={["acme-api"]} onClose={() => {}} onConnect={onConnect} />,
  );

const showComing = () => fireEvent.click(screen.getByRole("radio", { name: /Coming/ }));

it("lists the systems that connect today, keeps planned ones under Coming, and searches them", () => {
  open();
  expect(screen.getByRole("button", { name: /Vercel/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Netlify/ })).toBeNull();
  showComing();
  expect(screen.getByRole("button", { name: /Netlify.*Soon/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Vercel/ })).toBeNull();
  fireEvent.click(screen.getByRole("radio", { name: "Available" }));
  fireEvent.change(screen.getByRole("textbox", { name: "Search systems" }), { target: { value: "gitl" } });
  expect(screen.queryByRole("button", { name: /Vercel/ })).toBeNull();
  expect(screen.getByRole("button", { name: /GitLab/ })).toBeTruthy();
});

it("opens a dialog with the company's own fields", () => {
  open();
  fireEvent.click(screen.getByRole("button", { name: /Vercel/ }));
  expect(screen.getByRole("dialog", { name: /Connect Vercel/ })).toBeTruthy();
  expect(screen.getByLabelText("Team ID")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
});

it("says a planned system is not available yet", () => {
  open();
  showComing();
  fireEvent.click(screen.getByRole("button", { name: /Netlify/ }));
  expect(screen.getByText(/Syncing to Netlify is not available yet/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Connect" })).toBeNull();
});

it("asks for the target the sign-in is checked on and sends it", async () => {
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(screen.getByRole("button", { name: /Bitbucket/ }));
  fireEvent.change(screen.getByLabelText("Workspace"), { target: { value: "acme" } });
  fireEvent.change(screen.getByLabelText("Repository"), { target: { value: "web" } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect Bitbucket/ }));
  expect(screen.getByRole("button", { name: "Checking…" })).toBeTruthy();
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: { check_scope?: Record<string, string> } }];
  expect(draft.body.check_scope).toEqual({ workspace: "acme", repo_slug: "web" });
});

it("shows the check's answer when the sign-in is refused", async () => {
  const onConnect = vi.fn(async () => {
    throw new Error("CircleCI refused the sign-in");
  });
  open(onConnect);
  fireEvent.click(screen.getByRole("button", { name: /CircleCI/ }));
  fireEvent.submit(screen.getByRole("form", { name: /Connect CircleCI/ }));
  expect(await screen.findByText("CircleCI refused the sign-in")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
});

it("encrypts a typed token in the browser and sends only its ref", async () => {
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(screen.getByRole("button", { name: /CircleCI/ }));
  const token = screen.getByLabelText(/API token/);
  expect(token.getAttribute("type")).toBe("password");
  fireEvent.change(token, { target: { value: "  circle-token-for-test  " } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect CircleCI/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  expect(sealed).toEqual(["acme-api:circle-token-for-test"]);
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: { credentials: Record<string, unknown> } }];
  expect(JSON.stringify(draft.body)).not.toContain("circle-token-for-test");
  expect(Object.values(draft.body.credentials)).toEqual([{ credential_ref: "sealed-ref" }]);
});
