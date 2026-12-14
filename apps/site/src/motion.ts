import { useSyncExternalStore } from "react";
import { useReducedMotion } from "motion/react";

// One page-level switch that stops every moving picture (WCAG 2.2.2 Pause, Stop, Hide): the canvases, the timed
// loops and, through `data-motion` on the root, every CSS animation. Kept across visits.
const KEY = "locksmith-motion";
const subs = new Set<() => void>();
let paused = (() => {
  try {
    return localStorage.getItem(KEY) === "paused";
  } catch {
    return false;
  }
})();
const mark = () => {
  if (typeof document !== "undefined") document.documentElement.dataset.motion = paused ? "paused" : "on";
};
mark();

export function setPaused(next: boolean) {
  paused = next;
  try {
    localStorage.setItem(KEY, next ? "paused" : "on");
  } catch {
    // shortcut: private mode without storage keeps the choice for this visit only.
  }
  mark();
  subs.forEach((f) => f());
}

export const usePaused = () =>
  useSyncExternalStore(
    (f) => (subs.add(f), () => subs.delete(f)),
    () => paused,
    () => false,
  );

/** True when a picture should stand still: the visitor asked for less motion, or paused the page. */
export const useStill = () => {
  const reduced = useReducedMotion();
  return usePaused() || !!reduced;
};
