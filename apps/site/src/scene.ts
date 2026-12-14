import { useEffect, useRef, type RefObject } from "react";
import { useInView, useReducedMotion } from "motion/react";

// The canvas pictures' shared loop: size for the screen's pixel ratio, read the theme's colours, follow the
// pointer, and run only while the picture is on screen and the visitor has not asked for less motion. Off screen,
// under reduced motion, on a resize and on a theme change it draws one still frame.

export type Vec = readonly [number, number, number];

export type Colors = { brand: string; accent: string; violet: string; ink: string; bg: string; dark: boolean };

export type Frame = {
  ctx: CanvasRenderingContext2D;
  w: number;
  h: number;
  /** Seconds since the picture started, and since the last frame (0 for a still frame). */
  t: number;
  dt: number;
  /** The pointer in the canvas's own pixels; `active` while it is anywhere on the page. */
  pointer: { x: number; y: number; over: boolean; active: boolean };
  colors: Colors;
};

// A theme colour at an opacity, for canvas gradients. The tokens are hex; anything else is used as it is.
export const fade = (hex: string, a: number) => {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return hex;
  const n = parseInt(m[1]!, 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
};

// How light a hex colour is, 0 to 1.
export const luma = (hex: string) => {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return 0;
  const n = parseInt(m[1]!, 16);
  return (0.2126 * (n >> 16) + 0.7152 * ((n >> 8) & 255) + 0.0722 * (n & 255)) / 255;
};

/** Ease `from` toward `to` over about 1/rate seconds, whatever the frame rate. */
export const ease = (from: number, to: number, dt: number, rate = 4) => from + (to - from) * (1 - Math.exp(-dt * rate));

export function useScene(ref: RefObject<HTMLCanvasElement | null>, draw: (f: Frame) => void) {
  const seen = useInView(ref, { amount: 0.05 });
  const still = useReducedMotion();
  const paint = useRef(draw);
  useEffect(() => {
    paint.current = draw;
  });
  const time = useRef(0);
  const run = seen && !still;
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const pointer = { x: 0, y: 0, over: false, active: false };
    let frame = 0;
    let last = performance.now();
    const once = (dt: number) => {
      const css = getComputedStyle(canvas);
      const v = (name: string, or: string) => css.getPropertyValue(name).trim() || or;
      const bg = v("--background", "#1b1a18");
      const colors = {
        brand: v("--brand", "#3fd9c8"),
        // The brand colour as text: darker on a light page, so thin marks keep their contrast.
        accent: v("--brand-text", "#5fe0d1"),
        violet: v("--agent", "#8b7cf6"),
        ink: v("--foreground", "#f1eee8"),
        bg,
        dark: luma(bg) < 0.5,
      };
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      paint.current({ ctx, w, h, t: time.current, dt, pointer, colors });
      ctx.globalAlpha = 1;
      ctx.shadowBlur = 0;
    };
    const tick = (now: number) => {
      const dt = Math.min(now - last, 64) / 1000;
      last = now;
      time.current += dt;
      once(dt);
      frame = requestAnimationFrame(tick);
    };
    const follow = (e: PointerEvent) => {
      const b = canvas.getBoundingClientRect();
      pointer.x = e.clientX - b.left;
      pointer.y = e.clientY - b.top;
      pointer.active = true;
      pointer.over = pointer.x >= 0 && pointer.y >= 0 && pointer.x <= b.width && pointer.y <= b.height;
    };
    const leave = () => {
      pointer.active = false;
      pointer.over = false;
    };
    if (run) {
      frame = requestAnimationFrame((now) => ((last = now), tick(now)));
      window.addEventListener("pointermove", follow, { passive: true });
      document.documentElement.addEventListener("pointerleave", leave);
    } else once(0);
    const redraw = () => (run ? undefined : once(0));
    const resize = new ResizeObserver(redraw);
    resize.observe(canvas);
    const theme = new MutationObserver(redraw);
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("pointermove", follow);
      document.documentElement.removeEventListener("pointerleave", leave);
      resize.disconnect();
      theme.disconnect();
    };
  }, [run, ref]);
}
