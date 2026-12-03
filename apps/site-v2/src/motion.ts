// One switch for everything that keeps moving: the person's system setting, and the page's own pause button.
const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
let paused = false;
const listeners = new Set<() => void>();

export const still = () => paused || reduced.matches;
export const reducedMotion = () => reduced.matches;

/** Calls back whenever motion is switched on or off. */
export function onMotion(fn: () => void) {
  listeners.add(fn);
}

const tell = () => listeners.forEach((fn) => fn());
reduced.addEventListener("change", tell);

export function motionToggle(button: HTMLButtonElement | null) {
  if (!button) return;
  if (reduced.matches) button.hidden = true;
  button.addEventListener("click", () => {
    paused = !paused;
    button.setAttribute("aria-pressed", String(paused));
    button.textContent = paused ? "Play motion" : "Pause motion";
    document.documentElement.toggleAttribute("data-still", paused);
    tell();
  });
}
