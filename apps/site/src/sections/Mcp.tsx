import { useEffect, useRef, useState } from "react";
import { useInView, useReducedMotion } from "motion/react";
import type { CSSProperties } from "react";
import { Ban, Bot, KeyRound, Pause, Play, ShieldCheck, ShieldX } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Label } from "@locksmith-hq/ui/label";
import { Mark } from "@locksmith-hq/ui/mark";
import { Switch } from "@locksmith-hq/ui/switch";
import { AgentLogo } from "../Agents";
import { MCP } from "../content";
import { story, TOOLS } from "../policy";
import type { Tool } from "../policy";

const ROW = 44;

// The picture: an agent calls Locksmith, and Locksmith reaches the tools. A pulse runs along every open line;
// the picked tool's line is the brand colour, and a line the policy shuts carries nothing. The lines are drawn
// to the measured box, so they meet the tools at any width.
function Fan(props: { pick: Tool; shut: readonly string[]; onPick: (t: Tool) => void }) {
  const root = useRef<HTMLDivElement>(null);
  const [[w, h], setBox] = useState([520, TOOLS.length * ROW + 32]);
  const [paused, setPaused] = useState(false);
  const seen = useInView(root, { amount: 0.2 });
  const still = useReducedMotion();
  useEffect(() => {
    const el = root.current!;
    const seen = new ResizeObserver(() => setBox([el.clientWidth, el.clientHeight]));
    seen.observe(el);
    return () => seen.disconnect();
  }, []);
  // The grid in site.css: the agent in the first 24%, the vault in the next 32%, the tools in the rest.
  const cy = h / 2,
    a = w * 0.12 + 22,
    v0 = w * 0.4 - 34,
    v1 = w * 0.4 + 34,
    t = w * 0.56 + 6,
    mid = (v1 + t) / 2;
  const open = !props.shut.includes(props.pick.id);
  return (
    <div className="fan" ref={root} data-paused={paused || !seen || undefined}>
      <svg viewBox={`0 0 ${w} ${h}`} aria-hidden="true">
        <path className="fan-rail" d={`M${a} ${cy}H${v0}`} />
        <path className="fan-pulse" data-agent d={`M${a} ${cy}H${v0}`} pathLength={100} />
        {TOOLS.map((x, i) => {
          const y = cy + (i - (TOOLS.length - 1) / 2) * ROW;
          const d = `M${v1} ${cy}C${mid} ${cy} ${mid} ${y} ${t} ${y}`;
          const no = props.shut.includes(x.id);
          return (
            <g key={x.id} data-on={x.id === props.pick.id || undefined} data-no={no || undefined}>
              <path className="fan-rail" d={d} />
              {no ? null : <path className="fan-pulse" d={d} pathLength={100} style={{ "--i": i } as CSSProperties} />}
            </g>
          );
        })}
      </svg>
      <span className="fan-agent" aria-hidden="true">
        {(["Claude Code", "Cursor", "Codex"] as const).map((n) => (
          <AgentLogo key={n} name={n} />
        ))}
      </span>
      <span className="fan-vault" data-open={open || undefined}>
        <Mark size={40} open={open} />
        <strong>{MCP.hub}</strong>
      </span>
      <ul className="fan-tools" aria-label={MCP.tools}>
        {TOOLS.map((x) => (
          <li key={x.id}>
            <button
              type="button"
              aria-pressed={x.id === props.pick.id}
              data-no={props.shut.includes(x.id) || undefined}
              onClick={() => props.onPick(x)}
            >
              <img src={`/tools/${x.id}.svg`} alt="" width={20} height={20} />
              {x.name}
            </button>
          </li>
        ))}
      </ul>
      {still ? null : (
        <Button
          variant="outline"
          size="icon-sm"
          className="panel-pause"
          aria-label={paused ? "Play the animation" : "Pause the animation"}
          onClick={() => setPaused(!paused)}
        >
          {paused ? <Play /> : <Pause />}
        </Button>
      )}
    </div>
  );
}

const ICONS = [Bot, ShieldCheck, KeyRound] as const;

// The MCP server as the one door for every agent: what it means in a row, then the picture (an agent, Locksmith,
// the tools it reaches) beside what happens to one call, in three plain steps. The visitor picks a tool and
// switches it in or out of the policy, and the steps run again.
export function Mcp() {
  const [pick, setPick] = useState<Tool>(TOOLS[3]);
  // The tools the visitor took out of the policy.
  const [shut, setShut] = useState<readonly string[]>([]);
  const allowed = !shut.includes(pick.id);
  const { steps, call, answer } = story(pick, allowed);
  return (
    <section id="mcp" className="ground-surface" aria-labelledby="mcp-h">
      <div className="wrap">
        <div className="mcp-top">
          <div className="head">
            <h2 id="mcp-h">{MCP.title}</h2>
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
          <Fan pick={pick} shut={shut} onPick={setPick} />
          <div className="mcp-side" data-allowed={allowed}>
            <div className="mcp-ask">
              <img src={`/tools/${pick.id}.svg`} alt="" width={28} height={28} />
              <strong>
                {MCP.asks} {pick.name}
              </strong>
              <Label htmlFor="mcp-allow">{MCP.policy}</Label>
              <Switch
                id="mcp-allow"
                checked={allowed}
                onCheckedChange={(on) => setShut(on ? shut.filter((id) => id !== pick.id) : [...shut, pick.id])}
              />
            </div>
            {/* The key restarts the steps, so they run again for the picked tool under the policy. */}
            <ol className="mcp-steps" key={`${pick.id}-${allowed}`} aria-live="polite">
              {steps.map((x, i) => {
                const Icon = i === 2 && !allowed ? Ban : i === 1 && !allowed ? ShieldX : ICONS[i]!;
                return (
                  <li key={x.name} data-no={(i > 0 && !allowed) || undefined} style={{ "--i": i } as CSSProperties}>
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
