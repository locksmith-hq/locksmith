// How the tries at a secret ended, hour by hour or day by day. Drawn here and not with the kit's chart: its library writes
// to built-in prototypes while it loads, and the app freezes those (`freezePrototype`), so the window would stay white.
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { OUTCOMES, sum, type Overview } from "./overview";
import { LOOK } from "./SecretFlow";

/** As many names as fit below the bars. */
const NAMES = 8;

/** The numbers beside the bars, from 0 up: whole and round, five at most, the last at least `most`. */
export function scaleOf(most: number): number[] {
  let step = 1;
  for (let i = 0; step * 4 < most; i++) step = [2, 5, 10][i % 3]! * 10 ** Math.floor(i / 3);
  return Array.from({ length: Math.max(1, Math.ceil(most / step)) + 1 }, (_, i) => i * step);
}

export function ByDay({ steps, audited }: Pick<Overview, "steps" | "audited">) {
  const known = OUTCOMES.filter((o) => audited || o === "blocked");
  const scale = scaleOf(Math.max(...steps.map(sum)));
  const top = scale.at(-1)!;
  const every = Math.ceil(steps.length / NAMES);
  return (
    <div className="flex h-[252px] flex-col">
      <div className="mb-3.5 flex gap-4 text-xs text-muted-foreground">
        {known.map((o) => (
          <span key={o} className="flex items-center gap-1.5">
            <i className="size-2 rounded-[2px]" style={{ background: LOOK[o].color }} />
            {LOOK[o].label}
          </span>
        ))}
      </div>
      <div className="relative mb-6 ml-7 flex-1">
        {scale.map((n) => (
          <div key={n} aria-hidden className="absolute inset-x-0 border-t" style={{ bottom: `${(n / top) * 100}%` }}>
            <span className="absolute right-full -translate-y-1/2 pr-2 text-xs text-muted-foreground">{n}</span>
          </div>
        ))}
        <TooltipProvider>
          <ul aria-label="Over time" className="absolute inset-0 flex">
            {steps.map((s, i) => (
              <li key={s.label} className="relative min-w-0 flex-1">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div
                      role="img"
                      tabIndex={0}
                      aria-label={`${s.label}: ${known.map((o) => `${s[o]} ${LOOK[o].label}`).join(", ")}`}
                      className="flex h-full flex-col-reverse items-center rounded-sm hover:bg-muted/60"
                    >
                      {known
                        .filter((o) => s[o] > 0)
                        .map((o) => (
                          <i
                            key={o}
                            className="w-3/5 max-w-[22px] rounded-[3px] border border-card"
                            style={{ height: `${(s[o] / top) * 100}%`, background: LOOK[o].color }}
                          />
                        ))}
                    </div>
                  </TooltipTrigger>
                  <TooltipContent className="flex-col items-start">
                    <b className="font-semibold">{s.label}</b>
                    {known.map((o) => (
                      <span key={o}>{`${LOOK[o].label}: ${s[o]}`}</span>
                    ))}
                  </TooltipContent>
                </Tooltip>
                {i % every === 0 && (
                  <span
                    aria-hidden
                    className="absolute top-full left-1/2 -translate-x-1/2 pt-2 text-xs whitespace-nowrap text-muted-foreground"
                  >
                    {s.label}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </TooltipProvider>
      </div>
    </div>
  );
}
