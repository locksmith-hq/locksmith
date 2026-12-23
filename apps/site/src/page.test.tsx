// What a visitor can do on the home page: replay the two terminals, follow a call through the gate, take a tool out of
// the policy, try to read a sealed value, move around by the nav, and pick light or dark.
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AppearanceToggle } from "./appearance";
import { Collage } from "./Collage";
import { CALLS, LEAK, PRODUCTS } from "./content";
import { Flow } from "./Flow";
import { mount, Subpage } from "./pages";
import { setPath } from "./path";
import { Leak } from "./sections/Leak";
import { Mcp } from "./sections/Mcp";
import { FIELD, Nav } from "./sections/Nav";
import { Platform } from "./sections/Platform";
import { Secrets } from "./sections/Secrets";
import { stubFrames } from "./test-canvas";

const visitor = vi.hoisted(() => ({ sees: true, still: false }));
vi.mock("motion/react", async (original) => ({
  ...(await original<object>()),
  useInView: () => visitor.sees,
  useReducedMotion: () => visitor.still,
}));

beforeEach(() => {
  Object.assign(visitor, { sees: true, still: false });
  localStorage.clear();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  setPath("/");
});

const terminal = (i: number) => document.querySelectorAll(".leak-term pre")[i]!;
const lines = (i: number) => [...terminal(i).querySelectorAll(".leak-line")].map((l) => l.textContent);

it("the two terminals type out, end complete with their counts, and run again on a press", () => {
  const clock = stubFrames();
  render(<Leak />);
  clock.frames(20);
  expect(terminal(0).querySelector(".leak-cursor")).not.toBeNull();
  expect(terminal(0).querySelectorAll("[data-wait]").length).toBeGreaterThan(0);
  clock.frames(150, 160);
  expect(clock.waiting()).toBe(0);
  for (const [i, side] of [LEAK.without, LEAK.with].entries()) {
    const n = Number(side.lines.at(-1));
    expect(
      lines(i)
        .slice(0, -1)
        .map((l) => l?.trim()),
    ).toEqual(side.lines.slice(0, -1).map((l) => l.trim()));
    expect(lines(i).at(-1)).toBe(`${n}matches`);
  }
  fireEvent.click(screen.getByRole("button", { name: "Run again" }));
  clock.frames(5);
  expect(terminal(1).querySelectorAll("[data-wait]").length).toBeGreaterThan(0);
});

it("under reduced motion both terminals stand complete, with nothing to replay", () => {
  visitor.still = true;
  render(<Leak />);
  expect(terminal(0).querySelectorAll("[data-wait]")).toHaveLength(0);
  expect(screen.queryByRole("button", { name: "Run again" })).toBeNull();
});

it("the gate opens only as the call and its answer pass, and the loop rests off screen", () => {
  const clock = stubFrames();
  const runs: { currentTime: number; play: () => void; pause: () => void; cancel: () => void }[] = [];
  Element.prototype.animate = vi.fn(() => {
    const a = { currentTime: 0, play: vi.fn(), pause: vi.fn(), cancel: vi.fn() };
    runs.push(a);
    return a as unknown as Animation;
  });
  const { rerender, unmount } = render(<Flow service="GitHub" />);
  expect(screen.getByRole("img", { name: /The agent asks for git push/ })).toBeInTheDocument();
  const gate = () => {
    clock.frames(1);
    return document.querySelector<HTMLElement>(".flow-mark")!.dataset.open;
  };
  expect(gate()).toBe("false");
  runs[0]!.currentTime = 0.2 * 8000;
  expect(gate()).toBe("true");
  runs[0]!.currentTime = 0.45 * 8000;
  expect(gate()).toBe("false");
  runs[0]!.currentTime = 8000 + 0.7 * 8000;
  expect(gate()).toBe("true");
  visitor.sees = false;
  rerender(<Flow service="GitHub" />);
  for (const r of runs) expect(r.pause).toHaveBeenCalled();
  unmount();
  for (const r of runs) expect(r.cancel).toHaveBeenCalled();
});

it("a tool taken out of the policy is refused, and the call without Locksmith carries the key", async () => {
  const user = userEvent.setup({ pointerEventsCheck: 0 });
  render(<Mcp />);
  await user.click(
    screen
      .getAllByRole("listitem")
      .find((l) => l.textContent === "GitHub")!
      .querySelector("button")!,
  );
  expect(screen.getByText("GitHub is in Emily's agent policy.")).toBeInTheDocument();
  await user.click(screen.getByRole("switch"));
  expect(screen.getByText("GitHub is not in Emily's agent policy.")).toBeInTheDocument();
  expect(screen.getByText(/refused: host not in the agent policy/)).toBeInTheDocument();
  await user.click(screen.getByRole("radio", { name: "Without" }));
  expect(screen.queryByRole("switch")).toBeNull();
  expect(screen.getByText("The agent holds the key")).toBeInTheDocument();
  await user.click(screen.getByRole("radio", { name: "With Smith MCP" }));
  await user.click(screen.getByRole("switch"));
  expect(screen.getByText("GitHub is in Emily's agent policy.")).toBeInTheDocument();
});

it("trying to read a value shows ciphertext for a moment and ends sealed", () => {
  vi.useFakeTimers();
  render(<Secrets />);
  const cell = screen.getByRole("button", { name: "Try to read DATABASE_URL" });
  fireEvent.click(cell);
  const first = cell.querySelector("code")!.textContent;
  expect(first).toMatch(/^[A-Za-z0-9+/]{16}$/);
  act(() => void vi.advanceTimersByTime(140));
  expect(cell.querySelector("code")!.textContent).not.toBe(first);
  act(() => void vi.advanceTimersByTime(960));
  expect(cell).toHaveTextContent("Still sealed");
});

it("each workspace size shows its own list and picture", async () => {
  render(<Platform />);
  const tabs = screen.getAllByRole("tab");
  expect(screen.getByRole("tabpanel")).toHaveTextContent("smith run");
  await userEvent.click(tabs[1]!);
  expect(screen.getByRole("tabpanel")).toHaveTextContent("Emily Carter");
  await userEvent.click(tabs[2]!);
  expect(screen.getByRole("tabpanel")).toHaveTextContent("STRIPE_SECRET_KEY updated to v5");
});

it("the hero's pieces take turns on a wide screen", () => {
  vi.useFakeTimers();
  vi.spyOn(window, "matchMedia").mockImplementation(
    (media) => ({ matches: true, media, addEventListener() {}, removeEventListener() {} }) as unknown as MediaQueryList,
  );
  render(<Collage />);
  const on = () => [...document.querySelectorAll(".collage-set")].findIndex((s) => s.hasAttribute("data-on"));
  const seen = CALLS.map(() => {
    const at = on();
    act(() => void vi.advanceTimersByTime(5200));
    return at;
  });
  expect(seen).toEqual(CALLS.map((_, i) => i));
  expect(on()).toBe(0);
});

it("the nav marks the section in view, and its action goes to the form in the hero", async () => {
  let see: (id: string) => void = () => {};
  vi.stubGlobal(
    "IntersectionObserver",
    class {
      constructor(cb: (e: { isIntersecting: boolean; target: Element }[]) => void) {
        see = (id) => cb([{ isIntersecting: true, target: document.getElementById(id)! }]);
      }
      observe() {}
      disconnect() {}
    },
  );
  window.scrollTo = vi.fn();
  render(
    <>
      <Nav />
      <main>
        <section id="security">
          <input id={FIELD} />
        </section>
      </main>
    </>,
  );
  const link = screen.getByRole("link", { name: "Security" });
  expect(link).not.toHaveAttribute("aria-current");
  act(() => see("security"));
  expect(link).toHaveAttribute("aria-current", "location");
  await userEvent.click(document.querySelector<HTMLElement>(".nav-end > a")!);
  expect(document.getElementById(FIELD)).toHaveFocus();
  await userEvent.click(screen.getByRole("button", { name: "Products" }));
  const menu = await screen.findByRole("menu");
  expect(within(menu).getAllByRole("menuitem")).toHaveLength(PRODUCTS.items.length + 1);
});

it("the choice of light is kept for the next visit, and holds when storage is blocked", async () => {
  const { unmount } = render(<AppearanceToggle />);
  expect(document.documentElement.dataset.theme).toBe("dark");
  await userEvent.click(screen.getByRole("radio", { name: "Light" }));
  expect(document.documentElement.dataset.theme).toBe("light");
  unmount();
  render(<AppearanceToggle />);
  expect(screen.getByRole("radio", { name: "Light" })).toBeChecked();
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new Error("blocked");
  });
  await userEvent.click(screen.getByRole("radio", { name: "Dark" }));
  expect(document.documentElement.dataset.theme).toBe("dark");
});

it("where the browser can, the new theme spreads from the press and the marker is taken off after", async () => {
  let finish = () => {};
  document.startViewTransition = vi.fn((change: () => void) => {
    change();
    return { finished: new Promise<void>((done) => (finish = done)) } as ViewTransition;
  }) as never;
  try {
    render(<AppearanceToggle />);
    const light = screen.getByRole("radio", { name: "Light" });
    fireEvent.pointerDown(light, { clientX: 40, clientY: 20 });
    fireEvent.click(light);
    const root = document.documentElement;
    expect(root.style.getPropertyValue("--wipe-x")).toBe("40px");
    expect(root.dataset).toMatchObject({ theme: "light", wipe: "" });
    await act(async () => finish());
    expect(root.dataset.wipe).toBeUndefined();
  } finally {
    delete (document as { startViewTransition?: unknown }).startViewTransition;
  }
});

it("a page that breaks shows a calm screen with a way to reload, never a blank page", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  document.body.innerHTML = '<div id="root"></div>';
  const Broken = () => {
    throw new Error("boom");
  };
  await act(async () => mount(<Broken />));
  expect(screen.getByText("This page stopped working")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Reload the page" })).toBeInTheDocument();
  document.body.innerHTML = "";
});

it("a page of its own keeps the nav, the form and the footer around its content", () => {
  setPath("/pricing/");
  render(<Subpage>What it costs</Subpage>);
  expect(screen.getByRole("main")).toHaveTextContent("What it costs");
  expect(
    within(screen.getByRole("navigation", { name: "Sections" })).getByRole("link", { name: "Pricing" }),
  ).toHaveAttribute("aria-current", "page");
  expect(screen.getByLabelText("Email address")).toBeInTheDocument();
  expect(screen.getByRole("contentinfo")).toHaveTextContent("Privacy policy");
});
