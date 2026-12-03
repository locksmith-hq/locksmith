// The hero's entrance: the heading arrives as ciphertext and resolves into its words once, left to right. The
// real letters are in place from the start (so nothing shifts and a screen reader reads the plain heading); a
// letter still waiting shows a glyph over itself.
import { reducedMotion } from "./motion";

const GLYPHS = "0123456789abcdef";
const glyph = () => GLYPHS[Math.floor(Math.random() * 16)] ?? "0";

export function decode(heading: HTMLElement | null) {
  if (!heading) return;
  const text = heading.textContent?.trim() ?? "";
  if (reducedMotion() || !text) {
    heading.dataset.ready = "";
    return;
  }

  heading.setAttribute("aria-label", text);
  heading.textContent = "";
  const letters: HTMLElement[] = [];
  text.split(" ").forEach((word, w, words) => {
    const span = document.createElement("span");
    span.className = "word";
    span.setAttribute("aria-hidden", "true");
    for (const c of word) {
      const letter = document.createElement("span");
      letter.className = "ch";
      letter.textContent = c;
      letter.dataset.g = glyph();
      span.append(letter);
      letters.push(letter);
    }
    heading.append(span);
    if (w < words.length - 1) heading.append(" ");
  });
  heading.dataset.ready = "";

  const start = performance.now() + 200;
  const each = 26;
  const step = (now: number) => {
    const done = Math.floor((now - start) / each);
    letters.forEach((letter, i) => {
      if (i < done) delete letter.dataset.g;
      else if (letter.dataset.g !== undefined && Math.random() < 0.35) letter.dataset.g = glyph();
    });
    if (done < letters.length) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
