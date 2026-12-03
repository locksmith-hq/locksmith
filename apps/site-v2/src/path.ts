// "One call through the gateway": the section stays put while the page scrolls through its five steps, and the
// diagram follows. With reduced motion, or with no script, the section is an ordinary list beside a still diagram.
import { reducedMotion } from "./motion";

const GLYPHS = "0123456789abcdef";

export function path(section: HTMLElement | null) {
  const scene = section?.querySelector<HTMLElement>("[data-scene]");
  const steps = section?.querySelectorAll<HTMLElement>("[data-path-steps] > li");
  const gate = scene?.querySelector<SVGElement>(".node--gate .ls-vault-mark");
  const sealed = scene?.querySelector<HTMLElement>("[data-scene-cipher]");
  if (!section || !scene || !steps?.length) return;
  if (reducedMotion()) {
    scene.dataset.step = "all";
    return;
  }
  section.dataset.pinned = "";

  let step = 0;
  const show = (next: number) => {
    if (next === step) return;
    step = next;
    scene.dataset.step = String(step);
    steps.forEach((li, i) => li.toggleAttribute("data-on", i + 1 === step));
    // The gateway opens only while it is making the call.
    gate?.setAttribute("data-open", String(step === 4));
  };

  let queued = false;
  const measure = () => {
    queued = false;
    const box = section.getBoundingClientRect();
    const travel = box.height - window.innerHeight;
    const done = travel <= 0 ? 0 : Math.min(0.999, Math.max(0, -box.top / travel));
    show(Math.floor(done * steps.length) + 1);
  };
  const onScroll = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(measure);
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll);
  measure();

  // The stored value is ciphertext, and it keeps looking like it.
  if (sealed)
    window.setInterval(() => {
      if (document.hidden || document.documentElement.hasAttribute("data-still")) return;
      const chars = [...(sealed.textContent ?? "")];
      chars[Math.floor(Math.random() * chars.length)] = GLYPHS[Math.floor(Math.random() * 16)] ?? "0";
      sealed.textContent = chars.join("");
    }, 140);
}
