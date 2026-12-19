// Dark or light. The page opens dark, the way a terminal does; a visitor who picks light keeps it, under the
// same key as the console.
import { useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Moon, Sun } from "lucide-react";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";

type Appearance = "light" | "dark";
const KEY = "locksmith-appearance";
const saved = (): Appearance => {
  try {
    return localStorage.getItem(KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
};

const ICONS = [
  ["dark", "Dark", Moon],
  ["light", "Light", Sun],
] as const;

export function AppearanceToggle({ className }: { className?: string }) {
  // Dark first, as the prerendered page has it; the saved choice is read before the first paint.
  const [pref, setPref] = useState<Appearance>("dark");
  useLayoutEffect(() => setPref(saved()), []);
  const choose = (next: Appearance) => {
    try {
      localStorage.setItem(KEY, next);
    } catch {
      // Storage is blocked: the choice still holds for this visit.
    }
    setPref(next);
  };
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = pref;
    // The browser's own chrome follows the page (the colours are --background, as in index.html).
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute("content", pref === "light" ? "#f4f4f2" : "#1b1a18");
  }, [pref]);
  // The new theme spreads as a circle from where the toggle was pressed (site.css), where the browser can.
  const from = useRef<[number, number] | null>(null);
  const pick = (next: Appearance) => {
    const root = document.documentElement;
    if (!document.startViewTransition || matchMedia("(prefers-reduced-motion: reduce)").matches) return choose(next);
    const [x, y] = from.current ?? [innerWidth - 96, 36];
    root.style.setProperty("--wipe-x", `${x}px`);
    root.style.setProperty("--wipe-y", `${y}px`);
    root.dataset.wipe = "";
    document
      .startViewTransition(() => flushSync(() => choose(next)))
      .finished.catch(() => {})
      .finally(() => delete root.dataset.wipe);
  };
  return (
    <ToggleGroup
      type="single"
      size="sm"
      variant="outline"
      value={pref}
      onValueChange={(v) => v && pick(v as Appearance)}
      onPointerDown={(e) => (from.current = [e.clientX, e.clientY])}
      onKeyDown={() => (from.current = null)}
      aria-label="Appearance"
      className={className}
    >
      {ICONS.map(([v, label, I]) => (
        <ToggleGroupItem key={v} value={v} aria-label={label} title={label}>
          <I />
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}
