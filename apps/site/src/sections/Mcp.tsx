import { useEffect, useRef, useState } from "react";
import { useInView } from "motion/react";
import type { CSSProperties } from "react";
import { Ban, Bot, KeyRound, ShieldCheck, ShieldX, TriangleAlert } from "lucide-react";
import { McpIcon } from "@locksmith-hq/ui/kind-icon";
import { Label } from "@locksmith-hq/ui/label";
import { Mark } from "@locksmith-hq/ui/mark";
import { Switch } from "@locksmith-hq/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { AgentLogo } from "../Agents";
import { MCP } from "../content";
import { bare, story, TOOLS } from "../policy";
import type { Tool } from "../policy";

const ROW = 54;
// The vault's radius, in pixels.
const HUB = 48;

// The picture: an agent calls Locksmith, and Locksmith reaches the tools. A pulse runs along every open line;
// the picked tool's line is the brand colour, and a line the policy shuts carries nothing. The agent's line and
// the picked tool's line carry a steady stream of calls: violet into the vault, teal (the key added) out of it.
// The lines are drawn to the measured box, so they meet the tools at any width. Without Smith MCP (`bare`) the
// vault steps out, the lines slide back to start at the agent, which holds every key, and the picked line runs red.
function Fan(props: { pick: Tool; shut: readonly string[]; bare: boolean; onPick: (t: Tool) => void }) {
  const root = useRef<HTMLDivElement>(null);
  const [[w, h], setBox] = useState([520, TOOLS.length * ROW + 32]);
  const seen = useInView(root, { amount: 0.2 });
  useEffect(() => {
    const el = root.current!;
    const seen = new ResizeObserver(() => setBox([el.clientWidth, el.clientHeight]));
    seen.observe(el);
    return () => seen.disconnect();
  }, []);
  // The grid in site.css: the agent in the first 24%, the vault in the next 32%, the tools in the rest.
  const cy = h / 2,
    a = w * 0.12 + 30,
    hx = w * 0.4,
    v0 = hx - HUB,
    v1 = hx + HUB,
    t = w * 0.56 + 6,
    mid = (v1 + t) / 2;
  const open = !props.shut.includes(props.pick.id);
  return (
    <div className="fan" ref={root} data-paused={!seen || undefined} data-bare={props.bare || undefined}>
      <svg viewBox={`0 0 ${w} ${h}`} aria-hidden="true">
        <path className="fan-rail fan-in" d={`M${a} ${cy}H${v0}`} />
        <path className="fan-stream fan-in" data-agent d={`M${a} ${cy}H${v0}`} />
        {TOOLS.map((x, i) => {
          const y = cy + (i - (TOOLS.length - 1) / 2) * ROW;
          // From the vault, or straight from the agent without it; the same commands, so `d` can glide between them.
          const [s0, m] = props.bare ? [a, (a + t) / 2] : [v1, mid];
          // The attribute too, for browsers without the CSS `d` property (WebKit); CSS wins where it is supported.
          const raw = `M${s0} ${cy}C${m} ${cy} ${m} ${y} ${t} ${y}`;
          const d = `path("${raw}")`;
          const no = !props.bare && props.shut.includes(x.id);
          return (
            <g key={x.id} data-on={x.id === props.pick.id || undefined} data-no={no || undefined}>
              <path className="fan-rail" d={raw} style={{ d }} />
              {no ? null : x.id === props.pick.id ? (
                <path className="fan-stream" d={raw} style={{ d }} />
              ) : (
                <path className="fan-pulse" d={raw} pathLength={100} style={{ d, "--i": i } as CSSProperties} />
              )}
              <circle className="fan-end" cx={t} cy={y} r={3} />
            </g>
          );
        })}
      </svg>
      <span className="fan-agent" aria-hidden="true">
        {(["Claude Code", "Cursor", "Codex"] as const).map((n) => (
          <AgentLogo key={n} name={n} />
        ))}
        <span className="fan-keys">
          <KeyRound aria-hidden="true" />
          {MCP.keys}
        </span>
      </span>
      <span className="fan-vault" data-open={open || undefined} aria-hidden={props.bare || undefined}>
        <Mark size={54} open={open} />
        <strong>{MCP.hub}</strong>
      </span>
      <ul className="fan-tools" aria-label={MCP.tools}>
        {TOOLS.map((x) => (
          <li key={x.id}>
            <button
              type="button"
              aria-pressed={x.id === props.pick.id}
              data-no={(!props.bare && props.shut.includes(x.id)) || undefined}
              onClick={() => props.onPick(x)}
            >
              <img src={`/tools/${x.id}.svg`} alt="" width={24} height={24} />
              {x.name}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

const ICONS = [Bot, ShieldCheck, KeyRound] as const;

// The MCP server as the one door for every agent: what it means in a row, then the picture (an agent, Locksmith,
// the tools it reaches) beside what happens to one call, in three plain steps. The visitor picks a tool and
// switches it in or out of the policy, and the steps run again.
export function Mcp() {
  const [pick, setPick] = useState<Tool>(TOOLS[3]);
  // Shows the same call without Locksmith: the agent holds every key.
  const [without, setWithout] = useState(false);
  // The tools the visitor took out of the policy.
  const [shut, setShut] = useState<readonly string[]>([]);
  const allowed = without || !shut.includes(pick.id);
  const { steps, call, answer } = without ? bare(pick) : story(pick, allowed);
  return (
    <section id="mcp" className="ground-surface" aria-labelledby="mcp-h">
      <div className="wrap">
        <div className="mcp-top">
          <div className="head">
            <h2 id="mcp-h" className="icon-title icon-title-top">
              <McpIcon />
              <span>{MCP.title}</span>
            </h2>
            <p>{MCP.lead}</p>
          </div>
          <ul className="mcp-rules">
            {MCP.items.map((x) => (
              <li key={x.name}>
                <ShieldCheck aria-hidden="true" />
                <p>
                  <strong>{x.name}</strong>
                  <span>{x.text}</span>
                </p>
              </li>
            ))}
          </ul>
        </div>
        <div className="panel mcp" data-ui>
          <div className="mcp-picture">
            <ToggleGroup
              className="mcp-mode"
              type="single"
              size="sm"
              variant="outline"
              value={without ? "without" : "with"}
              onValueChange={(v) => v && setWithout(v === "without")}
              aria-label="Show the call"
            >
              <ToggleGroupItem value="with">{MCP.modes.with}</ToggleGroupItem>
              <ToggleGroupItem value="without">{MCP.modes.without}</ToggleGroupItem>
            </ToggleGroup>
            <Fan pick={pick} shut={shut} bare={without} onPick={setPick} />
          </div>
          <div className="mcp-side" data-allowed={allowed} data-bare={without || undefined}>
            <div className="mcp-ask">
              <img src={`/tools/${pick.id}.svg`} alt="" width={28} height={28} />
              <strong>
                {MCP.asks} {pick.name}
              </strong>
              {without ? (
                <span className="mcp-nopolicy">
                  <TriangleAlert aria-hidden="true" />
                  {MCP.nopolicy}
                </span>
              ) : (
                <>
                  <Label htmlFor="mcp-allow">{MCP.policy}</Label>
                  <Switch
                    id="mcp-allow"
                    checked={allowed}
                    onCheckedChange={(on) => setShut(on ? shut.filter((id) => id !== pick.id) : [...shut, pick.id])}
                  />
                </>
              )}
            </div>
            {/* The key restarts the steps, so they run again for the picked tool under the policy. */}
            <ol className="mcp-steps" key={`${pick.id}-${allowed}-${without}`} aria-live="polite">
              {steps.map((x, i) => {
                const Icon = without
                  ? ([KeyRound, ShieldX, TriangleAlert] as const)[i]!
                  : i === 2 && !allowed
                    ? Ban
                    : i === 1 && !allowed
                      ? ShieldX
                      : ICONS[i]!;
                const no = without || (i > 0 && !allowed);
                return (
                  <li key={x.name} data-no={no || undefined} style={{ "--i": i } as CSSProperties}>
                    <span className="mcp-step-icon">
                      <Icon aria-hidden="true" />
                    </span>
                    <strong>{x.name}</strong>
                    <span>{x.text}</span>
                  </li>
                );
              })}
            </ol>
            <p className="mcp-raw">
              <code>→ {call}</code>
              <code>← {answer}</code>
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
