// The canvas pictures: they move only on screen and for visitors who want motion, stand complete otherwise, follow the
// pointer, take the theme's colours, and leave nothing running behind.
import { act, fireEvent, render } from "@testing-library/react";
import { createRef } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { HeroDust, Particles } from "./Particles";
import { ease, fade } from "./scene";
import { Join } from "./sections/Closing";
import { Quantum } from "./sections/Quantum";
import { Readers } from "./sections/Readers";
import { stubCanvas, type Drawn } from "./test-canvas";

const visitor = vi.hoisted(() => ({ sees: true, still: false }));
vi.mock("motion/react", () => ({ useInView: () => visitor.sees, useReducedMotion: () => visitor.still }));

beforeEach(() => Object.assign(visitor, { sees: true, still: false }));
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.documentElement.removeAttribute("style");
});

const PICTURES = {
  "the hero's dust": <HeroDust />,
  "the ciphertext field": <Readers />,
  "the orb": <Quantum />,
  "the ledger chain": <Join joined={null} onJoined={() => {}} />,
};
const places = (d: Drawn[]) => d.map((m) => `${m.x.toFixed(2)},${m.y.toFixed(2)}`).join(" ");

it.each(Object.entries(PICTURES))("%s moves on screen, with every mark at a real place and opacity", (_, picture) => {
  const c = stubCanvas();
  render(picture);
  c.frames(2);
  const before = places(c.drawn);
  fireEvent.pointerMove(window, { clientX: 520, clientY: 260 });
  c.frames(30);
  expect(places(c.drawn)).not.toBe(before);
  expect(c.drawn.length).toBeGreaterThan(20);
  for (const m of c.drawn) {
    expect(Number.isFinite(m.x) && Number.isFinite(m.y), JSON.stringify(m)).toBe(true);
    expect(m.alpha).toBeGreaterThanOrEqual(0);
    expect(m.alpha).toBeLessThanOrEqual(1);
  }
});

it.each(Object.entries(PICTURES))("%s stands still, but drawn, under reduced motion", (_, picture) => {
  visitor.still = true;
  const c = stubCanvas();
  render(picture);
  expect(c.waiting()).toBe(0);
  expect(c.drawn.length).toBeGreaterThan(20);
});

it("a picture off screen does not animate, and one that is gone stops and lets the pointer go", () => {
  visitor.sees = false;
  const c = stubCanvas();
  render(<HeroDust />).unmount();
  expect(c.waiting()).toBe(0);
  visitor.sees = true;
  const off = vi.spyOn(window, "removeEventListener");
  const { unmount } = render(<HeroDust />);
  expect(c.waiting()).toBe(1);
  unmount();
  expect(c.waiting()).toBe(0);
  expect(off).toHaveBeenCalledWith("pointermove", expect.any(Function));
});

it("a still picture is drawn again in the new theme's colours", async () => {
  visitor.still = true;
  const root = document.documentElement;
  root.style.setProperty("--foreground", "#f1eee8");
  const c = stubCanvas();
  render(<HeroDust />);
  expect(new Set(c.drawn.map((m) => m.style))).toEqual(new Set(["#f1eee8"]));
  root.style.setProperty("--foreground", "#111111");
  await act(async () => {
    root.dataset.theme = "light";
  });
  expect(new Set(c.drawn.map((m) => m.style))).toEqual(new Set(["#111111"]));
  delete root.dataset.theme;
});

// The mark read back from the offscreen canvas: a square in the middle, its left half bolts (pure green).
const square = (x: number, y: number) =>
  x < 0.4 || x > 0.6 || y < 0.4 || y > 0.6 ? null : x < 0.5 ? [0, 255, 0, 255] : [255, 255, 255, 255];
const mark = (open: boolean) => {
  const anchor = createRef<HTMLDivElement>();
  return (
    <section>
      <div ref={anchor} />
      <Particles open={open} anchor={anchor} />
    </section>
  );
};
/** How many dots lie inside the square's place in the 1000 px box (84% of it, centred). */
const settled = (d: Drawn[]) =>
  d.filter((m) => m.x > 400 && m.x < 600 && m.y > 400 && m.y < 600).length / Math.max(1, d.length);

it("the points gather into the mark, the bolts in the brand colour, and scatter again", () => {
  const c = stubCanvas({ w: 1000, h: 1000, picture: square });
  render(mark(false));
  c.frames(2);
  const loose = settled(c.drawn);
  c.frames(400);
  expect(settled(c.drawn)).toBe(1);
  expect(loose).toBeLessThan(0.5);
  const bolts = c.drawn.filter((m) => m.style === "#3fd9c8");
  expect(bolts.length).toBeGreaterThan(0);
  expect(bolts.length).toBeLessThan(c.drawn.length);
  expect(Math.max(...bolts.map((m) => m.x))).toBeLessThan(
    Math.min(...c.drawn.filter((m) => m.style !== "#3fd9c8").map((m) => m.x)) + 15,
  );
  c.frames(350);
  expect(settled(c.drawn)).toBeLessThan(0.9);
});

it("once unlocked the mark stays together", () => {
  const c = stubCanvas({ w: 1000, h: 1000, picture: square });
  const { rerender } = render(mark(false));
  c.frames(5);
  rerender(mark(true));
  c.frames(300);
  for (let i = 0; i < 10; i++) {
    c.frames(100);
    expect(settled(c.drawn)).toBe(1);
  }
});

it("the pointer parts the points under it and leaves a trail that fades", () => {
  const c = stubCanvas({ w: 1000, h: 1000, picture: square });
  render(mark(true));
  c.frames(300);
  const count = c.drawn.length;
  // How far the ten nearest points of the mark (drawn last) are from the middle, where the pointer goes.
  const gap = () =>
    c.drawn
      .slice(-count)
      .map((m) => Math.hypot(m.x - 500, m.y - 500))
      .sort((a, b) => a - b)
      .slice(0, 10)
      .reduce((sum, d) => sum + d / 10, 0);
  const before = gap();
  fireEvent.pointerMove(window, { clientX: 460, clientY: 500 });
  c.frames(1);
  fireEvent.pointerMove(window, { clientX: 500, clientY: 500 });
  c.frames(1);
  expect(c.drawn.length).toBeGreaterThan(count);
  c.frames(20);
  expect(gap()).toBeGreaterThan(before * 1.3);
  fireEvent.pointerLeave(document.documentElement);
  c.frames(200);
  expect(c.drawn.length).toBe(count);
  expect(gap()).toBeCloseTo(before, 0);
});

it("easing ends in the same place at any frame rate, and only hex colours are faded", () => {
  const twice = ease(ease(0, 1, 0.05), 1, 0.05);
  expect(twice).toBeCloseTo(ease(0, 1, 0.1), 10);
  expect(fade("#3fd9c8", 0.5)).toBe("rgba(63, 217, 200, 0.5)");
  expect(fade("oklch(0.5 0 0)", 0.5)).toBe("oklch(0.5 0 0)");
});
