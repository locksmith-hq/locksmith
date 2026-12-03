// Light and dark, with the console's storage key, so one choice holds across Locksmith's pages.
const KEY = "locksmith-appearance";
const system = window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();

const current = () => document.documentElement.dataset.theme ?? (system.matches ? "dark" : "light");

/** Calls back after the colours change. */
export function onTheme(fn: () => void) {
  listeners.add(fn);
}

export function themeToggle(button: HTMLButtonElement | null) {
  const label = () =>
    button?.setAttribute("aria-label", `Switch to the ${current() === "dark" ? "light" : "dark"} appearance`);
  label();
  system.addEventListener("change", () => {
    label();
    listeners.forEach((fn) => fn());
  });
  button?.addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem(KEY, next);
    } catch {
      // Storage can be blocked; the choice then lasts for this visit.
    }
    label();
    listeners.forEach((fn) => fn());
  });
}
