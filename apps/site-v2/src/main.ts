import "@fontsource/chakra-petch/latin-400.css";
import "@fontsource/chakra-petch/latin-500.css";
import "@fontsource/chakra-petch/latin-600.css";
import "@fontsource/chakra-petch/latin-700.css";
import "@fontsource/azeret-mono/latin-400.css";
import "@fontsource/azeret-mono/latin-500.css";
import "@locksmith-hq/ui/styles/tokens.css";
import "./styles.css";
import { cipher } from "./cipher";
import { decode } from "./decode";
import { demo } from "./demo";
import { forms } from "./form";
import { mark } from "./mark";
import { motionToggle } from "./motion";
import { path } from "./path";
import { themeToggle } from "./theme";

const one = <T extends Element>(selector: string) => document.querySelector<T>(selector);

// The mark is drawn once here and placed wherever the page asks for it.
document.querySelectorAll<HTMLElement>("[data-mark]").forEach((slot) => {
  slot.innerHTML = mark(slot.dataset.mark === "small");
  if (slot.hasAttribute("data-open")) slot.firstElementChild?.setAttribute("data-open", "true");
});

themeToggle(one<HTMLButtonElement>("[data-theme-toggle]"));
motionToggle(one<HTMLButtonElement>("[data-motion-toggle]"));
decode(one<HTMLElement>("[data-decode]"));
cipher(one<HTMLCanvasElement>("[data-cipher]"));
forms(document.querySelectorAll<HTMLFormElement>("[data-join]"));
demo(one<HTMLElement>("[data-session]"));
path(one<HTMLElement>("[data-path]"));

// The header gains its edge once the page has moved.
const nav = one<HTMLElement>(".nav");
const edge = () => nav?.toggleAttribute("data-moved", window.scrollY > 8);
window.addEventListener("scroll", edge, { passive: true });
edge();
