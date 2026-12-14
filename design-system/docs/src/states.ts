// Shows a demo frozen in an interaction state. Every CSS rule that uses :hover, :focus-visible or :active is
// copied once with that pseudo-class widened to also match inside an element that has data-force="hover" (or
// "focus", "active"). The copy keeps the rule's @layer and @media, so the cascade stays the one the kit ships.
export const FORCED = ["hover", "focus", "active"] as const;
export type Forced = (typeof FORCED)[number];
const PSEUDO: Record<Forced, RegExp> = {
  hover: /:hover\b/g,
  focus: /:focus-visible\b/g,
  active: /:active\b/g,
};

function copy(rule: CSSRule): string {
  if (rule instanceof CSSStyleRule) {
    let sel = rule.selectorText;
    let hit = false;
    for (const s of FORCED) {
      sel = sel.replace(PSEUDO[s], (m) => {
        hit = true;
        return `:is(${m}, [data-force="${s}"] *)`;
      });
    }
    return hit ? `${sel} { ${rule.style.cssText} }` : "";
  }
  const inner = "cssRules" in rule ? [...(rule as CSSGroupingRule).cssRules].map(copy).join("") : "";
  if (!inner) return "";
  if (rule instanceof CSSLayerBlockRule) return `@layer ${rule.name} { ${inner} }`;
  if (rule instanceof CSSMediaRule) return `@media ${rule.conditionText} { ${inner} }`;
  if (rule instanceof CSSSupportsRule) return `@supports ${rule.conditionText} { ${inner} }`;
  return "";
}

// shortcut: the copies are made once per stylesheet count; after an HMR style edit, reload to refresh them.
let made = -1;
export function forceStates() {
  if (made === document.styleSheets.length) return;
  const own = document.getElementById("forced-states");
  const text = [...document.styleSheets]
    .filter((s) => s.ownerNode !== own)
    .flatMap((s) => {
      try {
        return [...s.cssRules].map(copy);
      } catch {
        return []; // a cross-origin sheet cannot be read
      }
    })
    .join("\n");
  const el = own ?? Object.assign(document.createElement("style"), { id: "forced-states" });
  el.textContent = text;
  document.head.append(el);
  made = document.styleSheets.length;
}
