import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { mockApp } from "./app-mock";
import conf from "../src-tauri/tauri.conf.json";

// In the app every page's code loads after Tauri froze `Object.prototype`. A library that assigns to what an object has
// from it (`x.valueOf = …`) then throws, and one that does so while it loads leaves the whole window white.
test("the window opens and every page draws with the frozen prototype of the real app", async () => {
  expect(conf.app.security.freezePrototype).toBe(true);
  const at = Date.now();
  mockApp((command, args) => {
    if (command === "session") return { signed_in: true, server: "https://locksmith.example.com", workspace: "org_a" };
    if (command === "plugin:findings|found") return { at: 0, files: 0, folders: [], findings: [], resolved: [] };
    if (command === "plugin:findings|refused") return [{ agent: "Codex", what: "/p/.env", at }];
    if (command === "plugin:settings|computer_name") return "Dana's MacBook Pro";
    if (command !== "api") return null;
    const { path } = args as { path: string };
    const me = { display_name: "Dana Levi", email: "dana@acme.example", avatar: null };
    const body = path === "/v1/me" ? me : { items: [{ id: "org_a", name: "Acme", role: "owner" }] };
    return {
      status: 200,
      body: JSON.stringify(path.startsWith("/v1/me") || path.startsWith("/v1/orgs") ? body : { items: [] }),
    };
  });
  document.body.innerHTML = '<div id="root"></div>';
  Object.freeze(Object.prototype);
  await import("./main");

  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  await userEvent.click(await screen.findByRole("radio", { name: "By day" }));
  expect(await screen.findByLabelText(/: 1 Blocked$/)).toBeVisible();
  const menu = within(screen.getByRole("navigation", { name: "Main" }));
  for (const { textContent: name } of menu.getAllByRole("button")) {
    await userEvent.click(menu.getByRole("button", { name: name! }));
    expect(screen.getByRole("heading", { level: 1, name: name! })).toBeVisible();
    expect(screen.queryByText("This page could not be shown")).toBeNull();
  }
});
