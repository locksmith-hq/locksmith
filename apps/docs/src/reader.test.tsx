// The docs as a reader uses them once the scripts run: search, the section being read, copying code, tabs that follow
// each other, the menu on a phone, and landing on an address.
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, expect, test, vi } from "vitest";

import { App } from "./App";
import { CodeTabs, TabSync } from "./components/code";
import { Search } from "./components/search";
import { Toc } from "./components/toc";
import { render as prerender } from "./entry-server";
import { SECTIONS } from "./nav";
import type { Entry } from "./search-index";

let host: HTMLDivElement;
let root: Root;

beforeAll(() => {
  // What jsdom lacks and the kit reaches for.
  class Observer {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  globalThis.ResizeObserver ??= Observer as unknown as typeof ResizeObserver;
  Element.prototype.scrollIntoView ??= () => {};
  window.matchMedia ??= (() => ({ matches: false, addEventListener() {}, removeEventListener() {} })) as never;
});
beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  localStorage.clear();
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(() => {
  act(() => root.unmount());
  document.body.innerHTML = "";
  location.hash = "";
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const show = (page: React.ReactNode) => act(async () => root.render(page));
const find = <T extends HTMLElement = HTMLElement>(css: string, text = "") =>
  [...document.querySelectorAll<T>(css)].find((e) => (e.textContent ?? "").includes(text))!;
const click = (e: HTMLElement) =>
  act(async () => {
    // Radix tabs answer the press, menus and buttons the click.
    e.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, button: 0 }));
    e.click();
  });
const key = (init: KeyboardEventInit, target: EventTarget = document.body) =>
  act(
    async () => void target.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, cancelable: true, ...init })),
  );
const type = (value: string) =>
  act(async () => {
    const input = find<HTMLInputElement>("[role=dialog] input");
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
const dialog = () => find("[role=dialog]");

const entries: Entry[] = [
  { r: "/secrets/share-links/", a: "", t: "Share links", h: "Share links", x: "send a value once", s: "Secrets" },
  {
    r: "/secrets/share-links/",
    a: "revoke",
    t: "Share links",
    h: "Revoke a link",
    x: "it stops at once",
    s: "Secrets",
  },
];

test("search says when it cannot load, tries again, and goes to the section picked", async () => {
  const answers = [new Response("", { status: 503 }), new Response(JSON.stringify(entries))];
  const fetched = vi.fn(async () => answers.shift()!);
  vi.stubGlobal("fetch", fetched);
  await show(<Search />);
  await key({ key: "k", ctrlKey: true });
  expect(find("[role=alert]").textContent).toContain("Search could not load");
  await click(find("button", "Try again"));
  expect(dialog().textContent).toContain("Type a word from any page");
  await type("nothing like it");
  expect(dialog().textContent).toContain("No pages match “nothing like it”");
  await type("link");
  expect([...document.querySelectorAll("[cmdk-item]")].map((e) => e.getAttribute("data-value"))).toEqual([
    "/secrets/share-links/#",
    "/secrets/share-links/#revoke",
  ]);
  // jsdom goes nowhere but to an anchor on the same page, so stand on the page the result is in.
  history.replaceState(null, "", "/secrets/share-links/");
  await click(find("[cmdk-item]", "Revoke a link"));
  expect(location.hash).toBe("#revoke");
  expect(dialog()).toBeUndefined();
  // The index is fetched once more after a failure, and never again once it is here.
  await key({ key: "/" });
  expect(dialog()).toBeDefined();
  expect(fetched).toHaveBeenCalledTimes(2);
  history.replaceState(null, "", "/");
});

test("a slash typed in a field is a slash, not a search", async () => {
  await show(
    <>
      <input id="field" />
      <Search />
    </>,
  );
  await key({ key: "/" }, document.getElementById("field")!);
  expect(dialog()).toBeUndefined();
});

test("the contents mark the first section on screen, and keep it between two", async () => {
  let seen: (e: { isIntersecting: boolean; target: Element }[]) => void = () => {};
  vi.stubGlobal(
    "IntersectionObserver",
    class {
      constructor(f: typeof seen) {
        seen = f;
      }
      observe() {}
      disconnect() {}
    },
  );
  const headings = ["install", "run", "stop"].map((id) => ({ id, text: id, depth: 2 }));
  await show(
    <>
      {headings.map((h) => (
        <h2 key={h.id} id={h.id} />
      ))}
      <Toc headings={headings} />
    </>,
  );
  const current = () => document.querySelector("nav [aria-current]")?.textContent;
  const scroll = (id: string, isIntersecting: boolean) =>
    act(async () => seen([{ isIntersecting, target: document.getElementById(id)! }]));
  expect(current()).toBe("install");
  await scroll("stop", true);
  await scroll("run", true);
  expect(current()).toBe("run");
  await scroll("run", false);
  expect(current()).toBe("stop");
  await scroll("stop", false);
  expect(current()).toBe("stop");
});

const TABS = [
  { label: "macOS", code: "brew", language: "sh" },
  { label: "Linux", code: "apt", language: "sh" },
];
const chosen = () => [...document.querySelectorAll("[role=tab][aria-selected=true]")].map((t) => t.textContent);

test("picking Linux once shows Linux in every such block, here and on the next page", async () => {
  const page = (
    <TabSync>
      <CodeTabs tabs={TABS} />
      <CodeTabs tabs={TABS} />
    </TabSync>
  );
  await show(page);
  expect(chosen()).toEqual(["macOS", "macOS"]);
  await click(find("[role=tab]", "Linux"));
  expect(chosen()).toEqual(["Linux", "Linux"]);
  act(() => root.unmount());
  root = createRoot(host);
  await show(page);
  expect(chosen()).toEqual(["Linux", "Linux"]);
});

test("the tabs still work when the browser keeps nothing", async () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw new Error("blocked");
  });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new Error("blocked");
  });
  await show(
    <TabSync>
      <CodeTabs tabs={TABS} />
    </TabSync>,
  );
  await click(find("[role=tab]", "Linux"));
  expect(chosen()).toEqual(["Linux"]);
});

test("the home page leads to every section", async () => {
  await show(<App route="/" source="" />);
  const links = [...document.querySelectorAll("main a")].map((a) => a.getAttribute("href"));
  for (const s of SECTIONS) expect(links).toContain(s.groups[0]!.items[0]!.route);
});

test("on a phone the menu holds the sections and the pages of this one", async () => {
  await show(<App route="/self-hosting/quick-start/" source={"# Quick start\n\nBody.\n"} />);
  await click(find("button[aria-label='Open navigation']"));
  const menu = dialog();
  for (const s of SECTIONS) expect(menu.textContent).toContain(s.title);
  expect(menu.querySelector('a[aria-current="page"]')?.getAttribute("href")).toBe("/self-hosting/quick-start/");
});

test("a link to a section goes there once the page is drawn, and a broken one does no harm", async () => {
  const scroll = vi.spyOn(Element.prototype, "scrollIntoView");
  location.hash = "#back-up";
  await show(<App route="/self-hosting/quick-start/" source={"# Quick start\n\n## Back up\n"} />);
  expect((scroll.mock.contexts[0] as HTMLElement).id).toBe("back-up");
  act(() => root.unmount());
  root = createRoot(host);
  location.hash = "#%E0%A4%A";
  await show(<App route="/self-hosting/quick-start/" source={"# Quick start\n"} />);
  expect(find("h1").textContent).toBe("Install with Docker Compose");
});

test("a built page carries its own title, and an unknown address says so", async () => {
  const page = await prerender("/self-hosting/quick-start/");
  expect(page.title).toMatch(/ · Locksmith docs$/);
  expect(page.html).toContain("<h1");
  expect(page.description).not.toBe("");
  expect((await prerender("/")).title).toBe("Locksmith docs");
  expect(await prerender("/no/such/page/")).toMatchObject({ title: "Page not found · Locksmith docs" });
});

test.each([
  ["the page it names", "/self-hosting/quick-start/", "/", "Install with Docker Compose"],
  ["the address, where the page names none", undefined, "/self-hosting/quick-start", "Install with Docker Compose"],
  ["not found, for an address with no page", undefined, "/nope/", "Page not found"],
])("the browser draws %s", async (_, named, path, title) => {
  vi.resetModules();
  document.body.innerHTML = `<div id="root"${named ? ` data-route="${named}"` : ""}></div>`;
  history.replaceState(null, "", path);
  await act(async () => void (await import("./entry-client")));
  expect(find("h1").textContent).toContain(title);
  history.replaceState(null, "", "/");
});
