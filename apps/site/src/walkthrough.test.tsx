// The product section: a press opens a console page beside its line, and the saved pages are safe to show.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import { WALKTHROUGH } from "./content";
import { SCREENS } from "./screens";
import { Nav } from "./sections/Nav";
import { Walkthrough } from "./sections/Walkthrough";
import { stubCanvas } from "./test-canvas";

const saved = join(import.meta.dirname, "../public/console");
let width = 830;
let resize = () => {};
beforeEach(() => {
  width = 830;
  vi.spyOn(Element.prototype, "clientWidth", "get").mockImplementation(() => width);
  vi.spyOn(Element.prototype, "clientHeight", "get").mockReturnValue(580);
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(change: () => void) {
        resize = change;
      }
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  delete document.documentElement.dataset.theme;
});

const pages = () => [...document.querySelectorAll("iframe")].map((f) => f.getAttribute("src"));
const shown = () => document.querySelector(".walk-shot[data-shown] iframe")?.getAttribute("src");
const load = () => document.querySelectorAll("iframe").forEach((f) => fireEvent.load(f));

it("a press on a line shows its console page, and only pages that were reached are loaded", async () => {
  render(<Walkthrough />);
  load();
  expect(pages()).toEqual(["/console/sessions.html"]);
  expect(shown()).toBe("/console/sessions.html");
  const grants = screen.getByRole("button", { name: /Give an agent one key/ });
  await userEvent.hover(grants);
  expect(pages()).toEqual(["/console/sessions.html", "/console/grants.html"]);
  expect(shown()).toBe("/console/sessions.html");
  await userEvent.click(grants);
  load();
  expect(shown()).toBe("/console/grants.html");
  expect(grants).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByRole("img", { name: /Grants page/ })).toBeInTheDocument();
});

it("a wide frame scales the desktop console, and a narrow one shows the phone layout", () => {
  render(<Walkthrough />);
  const page = document.querySelector("iframe")!;
  expect(page.style.width).toBe("1180px");
  expect(page.style.transform).toMatch(/^scale\(0\.7033/);
  width = 340;
  resize();
  expect(page.style.width).toBe("390px");
});

it("the console page takes the theme of the site, also when the visitor changes it", async () => {
  document.documentElement.dataset.theme = "light";
  const page = document.implementation.createHTMLDocument();
  vi.spyOn(HTMLIFrameElement.prototype, "contentDocument", "get").mockReturnValue(page);
  render(<Walkthrough />);
  load();
  const root = page.documentElement;
  expect(root.dataset.theme).toBe("light");
  await act(async () => void (document.documentElement.dataset.theme = "dark"));
  expect(root.dataset.theme).toBe("dark");
});

it("each line has its saved page: the console's own, on made-up data, with no script and out of search", () => {
  expect(WALKTHROUGH.items.map((x) => x.screen)).toEqual([...SCREENS]);
  for (const name of SCREENS) {
    const html = readFileSync(join(saved, `${name}.html`), "utf8");
    expect(html, name).toContain('<meta name="robots" content="noindex" />');
    expect(html, name).not.toMatch(/<script|tomer|tel aviv|jerusalem/i);
    for (const [, host] of html.matchAll(/[\w.-]+@([\w.-]+\.\w+)/g)) expect(host, name).toMatch(/\.example$/);
  }
  const css = readFileSync(join(saved, "console.css"), "utf8");
  for (const [, font] of css.matchAll(/url\((fonts\/[\w-]+\.woff2)\)/g))
    expect(existsSync(join(saved, font!))).toBe(true);
});

it("every section the nav names is on the home page", () => {
  stubCanvas();
  Element.prototype.animate = vi.fn(() => ({ play() {}, pause() {}, cancel() {} }) as unknown as Animation);
  render(<Nav />);
  const names = [...document.querySelectorAll('nav a[href^="/#"]')].map((a) => a.getAttribute("href")!.slice(2));
  render(<App />);
  expect(names.length).toBeGreaterThan(3);
  for (const id of names) expect(document.getElementById(id), id).not.toBeNull();
});
