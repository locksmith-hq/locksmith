// The waiting list form as the live docs show it: built with VITE_WAITLIST_URL (read when the module loads, so it is
// stubbed before a fresh import).
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetModules();
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

async function show(url: string | undefined) {
  if (url) vi.stubEnv("VITE_WAITLIST_URL", url);
  const { Waitlist } = await import("./waitlist");
  await act(async () => root.render(<Waitlist />));
}

async function submit(email: string, answer: unknown, status = 200) {
  const send = vi.fn(async () => new Response(JSON.stringify(answer), { status }));
  vi.stubGlobal("fetch", send);
  const input = host.querySelector<HTMLInputElement>("input[type=email]")!;
  await act(async () => {
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    set.call(input, email);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await act(async () => {
    host.querySelector("form")!.requestSubmit();
  });
  return send;
}

it("without an address the notice shows and there is no form", async () => {
  await show(undefined);
  expect(host.textContent).toContain("The waiting list opens here soon.");
  expect(host.querySelector("form")).toBeNull();
});

it("a sign-up posts from the docs and asks to check the inbox", async () => {
  await show("https://list.example/");
  const send = await submit("dana@example.com", { ok: true, confirm: true });
  expect(send).toHaveBeenCalledWith(
    "https://list.example/",
    expect.objectContaining({ body: JSON.stringify({ email: "dana@example.com", source: "docs" }) }),
  );
  expect(host.textContent).toContain("Check your inbox.");
  expect(host.textContent).toContain("dana@example.com");
});

it("says the email is on the list when no confirmation is sent", async () => {
  await show("https://list.example/");
  await submit("dana@example.com", { ok: true, confirm: false });
  expect(host.textContent).toContain("You are on the waiting list.");
});

it("shows what went wrong and keeps the form", async () => {
  await show("https://list.example/");
  await submit("dana@example.com", { error: "busy" }, 429);
  expect(host.querySelector("[role=alert]")?.textContent).toContain("Too many tries");
  expect(host.querySelector("form")).not.toBeNull();
});
