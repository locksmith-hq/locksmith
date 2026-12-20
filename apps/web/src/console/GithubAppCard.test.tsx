import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { GithubAppCard, isLogin } from "./GithubAppCard";

// The API's answers: each read of the app takes the next status (the last one repeats); a setup records its
// organization.
type Status = {
  app: null | { slug: string; html_url: string; owner?: string | null; source: string };
  can_create: boolean;
};
const api = vi.hoisted(() => ({ reads: [] as Status[], started: [] as (string | undefined)[] }));
vi.mock("./live", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./live")>()),
  send: async (call: (r: Record<string, (...a: (string | undefined)[]) => Promise<unknown>>) => Promise<unknown>) =>
    call({
      githubApp: async () => (api.reads.length > 1 ? api.reads.shift() : api.reads[0]),
      startGithubAppSetup: async (organization) => {
        api.started.push(organization);
        return { start_url: "https://gw.example/oauth/github-app/new?state=s", binding: "the-binding" };
      },
    }),
}));

beforeEach(() => {
  api.reads = [{ app: null, can_create: true }];
  api.started = [];
});

it("checks GitHub organization logins", () => {
  for (const ok of ["acme", "acme-co", "a1"]) expect(isLogin(ok)).toBe(true);
  for (const bad of ["", "-a", "a-", "a--b", "a b", "a/b", "x".repeat(40)]) expect(isLogin(bad)).toBe(false);
});

it("shows the app in use with a link to it, and no create button", async () => {
  api.reads = [
    {
      app: {
        slug: "locksmith-acme",
        html_url: "https://github.com/apps/locksmith-acme",
        owner: "acme",
        source: "created",
      },
      can_create: false,
    },
  ];
  render(<GithubAppCard say={() => {}} />);
  expect(await screen.findByText(/install locksmith-acme, owned by acme/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "Open on GitHub" }).getAttribute("href")).toBe(
    "https://github.com/apps/locksmith-acme",
  );
  expect(screen.queryByRole("button", { name: "Create GitHub App" })).toBeNull();
});

it("says how to set an app when this install cannot create one", async () => {
  api.reads = [{ app: null, can_create: false }];
  render(<GithubAppCard say={() => {}} />);
  expect(await screen.findByText(/LOCKSMITH_GITHUB_APP_/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Create GitHub App" })).toBeNull();
});

it("creates the app in an organization through the gateway's popup and hands it the binding", async () => {
  const popup = { closed: false, close: vi.fn(), postMessage: vi.fn(), location: { href: "" } };
  const open = vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  const say = vi.fn();
  render(<GithubAppCard say={say} />);
  fireEvent.click(await screen.findByRole("button", { name: "Create GitHub App" }));
  const org = screen.getByLabelText("Organization");
  fireEvent.change(org, { target: { value: "bad/org" } });
  expect((screen.getByRole("button", { name: "Continue to GitHub" }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(org, { target: { value: "acme" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue to GitHub" }));
  await waitFor(() => expect(popup.location.href).toBe("https://gw.example/oauth/github-app/new?state=s"));
  expect(api.started).toEqual(["acme"]);
  expect(open).toHaveBeenCalled();

  // The gateway's page asks for the binding; only a message from that popup and origin gets it.
  window.dispatchEvent(
    new MessageEvent("message", {
      origin: "https://evil.example",
      source: popup as unknown as Window,
      data: { type: "locksmith-github-app-ready" },
    }),
  );
  expect(popup.postMessage).not.toHaveBeenCalled();
  window.dispatchEvent(
    new MessageEvent("message", {
      origin: "https://gw.example",
      source: popup as unknown as Window,
      data: { type: "locksmith-github-app-ready" },
    }),
  );
  expect(popup.postMessage).toHaveBeenCalledWith(
    { type: "locksmith-github-app-binding", binding: "the-binding" },
    "https://gw.example",
  );

  // GitHub made it: the last page tells the console, which reads the app again.
  api.reads = [
    {
      app: {
        slug: "locksmith-acme",
        html_url: "https://github.com/apps/locksmith-acme",
        owner: "acme",
        source: "created",
      },
      can_create: false,
    },
  ];
  window.dispatchEvent(
    new MessageEvent("message", {
      origin: "https://gw.example",
      source: popup as unknown as Window,
      data: { type: "locksmith-github-app", ok: true },
    }),
  );
  expect(await screen.findByRole("link", { name: "Open on GitHub" })).toBeTruthy();
  expect(say).toHaveBeenCalledWith("GitHub App created");
  open.mockRestore();
});

it("shows why the gateway did not finish", async () => {
  const popup = { closed: false, close: vi.fn(), postMessage: vi.fn(), location: { href: "" } };
  const open = vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  render(<GithubAppCard say={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "Create GitHub App" }));
  fireEvent.click(screen.getByRole("button", { name: "Continue to GitHub" }));
  await waitFor(() => expect(popup.location.href).not.toBe(""));
  expect(api.started).toEqual([undefined]);
  window.dispatchEvent(
    new MessageEvent("message", {
      origin: "https://gw.example",
      source: popup as unknown as Window,
      data: { type: "locksmith-github-app", ok: false, reason: "not_saved" },
    }),
  );
  expect(await screen.findByText(/could not save it/)).toBeTruthy();
  open.mockRestore();
});
