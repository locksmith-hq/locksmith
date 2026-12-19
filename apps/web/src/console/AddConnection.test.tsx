import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AddConnection } from "./AddConnection";
import { sampleProviders } from "./sampleProviders";

// A typed token is sealed in the browser (live's `sealConnectionToken`); here the seal answers with a fixed ref. An
// OAuth sign-in is started and read through live too; here GitLab has an OAuth app and its sign-in is done on the
// second read.
const sealed = vi.hoisted(() => [] as string[]);
const oauth = vi.hoisted(() => ({ apps: ["gitlab"], reads: 0, started: [] as string[] }));
vi.mock("./live", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./live")>()),
  send: async (call: (r: Record<string, (...a: string[]) => Promise<unknown>>) => Promise<unknown>) =>
    call({
      sealConnectionToken: async (project, value) => {
        sealed.push(`${project}:${value}`);
        return "sealed-ref";
      },
      listOAuthApps: async () => oauth.apps,
      startOAuthSignIn: async (project, provider) => {
        oauth.started.push(`${project}:${provider}`);
        return { id: "oaf_1", start_url: "https://gw.example/oauth/start?state=s", expires_at: "" };
      },
      oauthSignIn: async () =>
        ++oauth.reads < 2
          ? { id: "oaf_1", provider: "gitlab", status: "pending" }
          : { id: "oaf_1", provider: "gitlab", status: "done", credential_ref: "oauth-ref" },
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

it("signs in with OAuth in a popup and sends only the sealed sign-in's ref", async () => {
  const popup = { closed: false, close: vi.fn(), location: { href: "" } };
  const opened = vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(screen.getByRole("button", { name: /GitLab/ }));
  // Without a sign-in yet, Connect asks for one.
  fireEvent.submit(await screen.findByRole("form", { name: /Connect GitLab/ }));
  expect(await screen.findByText("Sign in with GitLab first.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Sign in with GitLab" }));
  await waitFor(() => expect(popup.location.href).toBe("https://gw.example/oauth/start?state=s"));
  expect(opened).toHaveBeenCalled();
  expect(oauth.started).toEqual(["acme-api:gitlab"]);
  // The popup's last page tells the dialog to read the flow now.
  window.dispatchEvent(
    new MessageEvent("message", { origin: "https://gw.example", data: { type: "locksmith-oauth" } }),
  );
  window.dispatchEvent(
    new MessageEvent("message", { origin: "https://gw.example", data: { type: "locksmith-oauth" } }),
  );
  expect(await screen.findByText("Signed in to GitLab")).toBeTruthy();
  fireEvent.submit(screen.getByRole("form", { name: /Connect GitLab/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [
    { body: { auth_method: string; credentials: Record<string, unknown> } },
  ];
  expect(draft.body.auth_method).toBe("oauth2");
  expect(draft.body.credentials).toEqual({ token: { credential_ref: "oauth-ref" } });
  opened.mockRestore();
});

it("offers a token instead of OAuth", async () => {
  open();
  fireEvent.click(screen.getByRole("button", { name: /GitLab/ }));
  fireEvent.click(await screen.findByRole("button", { name: "Use a token instead" }));
  expect(screen.getByLabelText(/Project or personal access token/)).toBeTruthy();
});

it("shows only the token sign-in when the install has no OAuth app for the provider", async () => {
  oauth.apps = [];
  open();
  fireEvent.click(screen.getByRole("button", { name: /GitLab/ }));
  expect(await screen.findByLabelText(/Project or personal access token/)).toBeTruthy();
  await waitFor(() => expect(screen.queryByRole("button", { name: "Sign in with GitLab" })).toBeNull());
  expect(screen.queryByRole("button", { name: "Use a token instead" })).toBeNull();
});
