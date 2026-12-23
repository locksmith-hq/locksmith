import { act } from "@testing-library/react";
import { vi } from "vitest";

/** One mark drawn on the canvas: what it is, where, its colour and its opacity. */
export type Drawn = {
  op: "rect" | "text" | "fill" | "stroke";
  x: number;
  y: number;
  style: string;
  alpha: number;
  text?: string;
};

/**
 * jsdom draws nothing, so this stands in for the canvas and the clock: it keeps what each frame drew, and `frames`
 * runs the page's animation frames by hand. `picture` answers what an offscreen canvas reads back, pixel by pixel.
 */
export function stubCanvas({
  w = 1000,
  h = 500,
  picture,
}: { w?: number; h?: number; picture?: (x: number, y: number) => number[] | null } = {}) {
  const drawn: Drawn[] = [];
  const contexts = new WeakMap<HTMLCanvasElement, CanvasRenderingContext2D>();
  let last = { x: 0, y: 0 };
  const make = (canvas: HTMLCanvasElement) => {
    const add = (op: Drawn["op"], x: number, y: number, style: unknown, text?: string) => {
      // The offscreen canvas a shape is read back from is not part of the picture.
      if (canvas.isConnected)
        drawn.push({ op, x, y, style: String(style), alpha: ctx.globalAlpha, ...(text ? { text } : {}) });
    };
    const gradient = () => ({ addColorStop() {}, toString: () => "gradient" });
    const at = (x: number, y: number) => void (last = { x, y });
    const ctx = {
      canvas,
      globalAlpha: 1,
      fillStyle: "",
      strokeStyle: "",
      shadowBlur: 0,
      setTransform() {},
      scale() {},
      beginPath() {},
      closePath() {},
      setLineDash() {},
      clearRect: () => {
        drawn.length = 0;
      },
      moveTo: at,
      lineTo: at,
      arc: at,
      fill: () => add("fill", last.x, last.y, ctx.fillStyle),
      stroke: () => add("stroke", last.x, last.y, ctx.strokeStyle),
      fillRect: (x: number, y: number, rw: number, rh: number) => add("rect", x + rw / 2, y + rh / 2, ctx.fillStyle),
      fillText: (text: string, x: number, y: number) => add("text", x, y, ctx.fillStyle, text),
      createLinearGradient: gradient,
      createRadialGradient: gradient,
      getImageData: (_x: number, _y: number, pw: number, ph: number) => {
        const data = new Uint8ClampedArray(pw * ph * 4);
        for (let y = 0; y < ph; y++)
          for (let x = 0; x < pw; x++) data.set(picture?.(x / pw, y / ph) ?? [0, 0, 0, 0], (y * pw + x) * 4);
        return { data };
      },
    };
    return ctx as unknown as CanvasRenderingContext2D;
  };
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(function (this: HTMLCanvasElement) {
    if (!contexts.has(this)) contexts.set(this, make(this));
    return contexts.get(this) as never;
  });
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(w);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(h);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, w, h));
  vi.stubGlobal("Path2D", class {});
  return { drawn, ...stubFrames() };
}

/** The page's clock and animation frames, run by hand. */
export function stubFrames() {
  let now = 0;
  let id = 0;
  const queue = new Map<number, FrameRequestCallback>();
  vi.spyOn(performance, "now").mockImplementation(() => now);
  vi.stubGlobal("requestAnimationFrame", (f: FrameRequestCallback) => (queue.set(++id, f), id));
  vi.stubGlobal("cancelAnimationFrame", (n: number) => queue.delete(n));
  return {
    /** Frames asked for and not yet run: none when nothing animates. */
    waiting: () => queue.size,
    /** Runs `n` frames, `ms` apart, each drawn before the next. */
    frames: (n: number, ms = 16) => {
      for (let i = 0; i < n; i++)
        act(() => {
          now += ms;
          const run = [...queue.values()];
          queue.clear();
          for (const f of run) f(now);
        });
    },
  };
}
