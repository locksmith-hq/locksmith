import { useEffect, useRef, useState } from "react";
import { Pill } from "@locksmith-hq/ui/pill";
import { WALKTHROUGH } from "../content";
import type { Screen } from "../screens";

const theme = () => document.documentElement.dataset.theme ?? "dark";

// One console page, drawn at a real screen's width and scaled to its frame. In a narrow frame it is the console's own
// phone layout. The file is a saved page with no script (console-pages/build.mjs), so this page gives it its theme.
function Shot({ screen, shown }: { screen: Screen; shown: boolean }) {
  const frame = useRef<HTMLIFrameElement>(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    const page = frame.current!;
    const box = page.parentElement!;
    const fit = () => {
      const width = box.clientWidth < 560 ? 390 : 1180;
      const scale = box.clientWidth / width;
      page.style.width = `${width}px`;
      page.style.height = `${box.clientHeight / scale}px`;
      page.style.transform = `scale(${scale})`;
    };
    const dress = () => {
      const root = page.contentDocument?.documentElement;
      if (root) root.dataset.theme = theme();
    };
    const loaded = () => {
      dress();
      setReady(true);
    };
    fit();
    // The prerendered page may have loaded it before React took over.
    if (page.contentDocument?.readyState === "complete" && page.contentDocument.URL !== "about:blank") loaded();
    page.addEventListener("load", loaded);
    const size = new ResizeObserver(fit);
    size.observe(box);
    const look = new MutationObserver(dress);
    look.observe(document.documentElement, { attributeFilter: ["data-theme"] });
    return () => {
      page.removeEventListener("load", loaded);
      size.disconnect();
      look.disconnect();
    };
  }, []);
  return (
    <div className="walk-shot" inert data-shown={(shown && ready) || undefined}>
      <iframe ref={frame} src={`/console/${screen}.html`} title={`Console: ${screen}`} loading="lazy" tabIndex={-1} />
    </div>
  );
}

// The product: five things people do in Locksmith, beside the console page where they do each. Pressing one opens its
// page. The pages are the real console on sample data; they are pictures here, so they take no pointer or keyboard.
export function Walkthrough() {
  const [at, setAt] = useState<Screen>(WALKTHROUGH.items[0].screen);
  // A page loads when it is first opened, or when the pointer or the keyboard reaches its line, and stays.
  const [opened, setOpened] = useState<Screen[]>([at]);
  const open = (screen: Screen) => setOpened((had) => (had.includes(screen) ? had : [...had, screen]));
  const item = WALKTHROUGH.items.find((x) => x.screen === at)!;
  return (
    <section id="console" className="ground-surface" aria-labelledby="console-h">
      <div className="wrap">
        <div className="head">
          <h2 id="console-h">{WALKTHROUGH.title}</h2>
        </div>
        <div className="walk">
          <ul className="walk-list">
            {WALKTHROUGH.items.map((x) => (
              <li key={x.screen}>
                <button
                  type="button"
                  aria-pressed={x.screen === at}
                  onPointerEnter={() => open(x.screen)}
                  onFocus={() => open(x.screen)}
                  onClick={() => {
                    open(x.screen);
                    setAt(x.screen);
                  }}
                >
                  <strong>
                    {x.name}
                    {"next" in x && <Pill>Next release</Pill>}
                  </strong>
                  <span className="walk-text">{x.text}</span>
                </button>
              </li>
            ))}
          </ul>
          <div className="walk-view">
            <div className="walk-window" role="img" aria-label={item.picture}>
              {opened.map((screen) => (
                <Shot key={screen} screen={screen} shown={screen === at} />
              ))}
            </div>
            <p className="walk-note">{WALKTHROUGH.note}</p>
          </div>
        </div>
      </div>
    </section>
  );
}
