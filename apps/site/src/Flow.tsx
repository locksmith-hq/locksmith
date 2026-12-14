import { useEffect, useRef, useState } from "react";
import { useStill } from "./motion";
import { useInView } from "motion/react";
import { Bot, Cloud, CreditCard, GitBranch, type LucideIcon } from "lucide-react";
import { Mark } from "@locksmith-hq/ui/mark";

// How an agent acts without the key, with Locksmith's mark as the gate. As a call nears, the mark unlocks the way
// it does everywhere on the site (the bolts draw back, then the ring turns a twelfth); the call slides into the
// keyhole and comes out the far side teal, carrying the key, and the mark locks again behind it. The answer comes
// back the same way and leaves plain, the key taken off. One 8 s loop, paused off screen; under reduced motion it
// stands locked, mid-call.

const T = 8000;
type Tone = "agent" | "key" | "plain";
type Way = { Icon: LucideIcon; zones: [string, string]; pills: [string, Tone][]; say: string };
const WAYS: Record<string, Way> = {
  "Stripe API": {
    Icon: CreditCard,
    zones: ["No secrets on this side", "The key is used here"],
    pills: [
      ["lsk_8f2a|GET /charges", "agent"],
      ["sk_live_••••|GET /charges", "key"],
      ["200|+ key", "key"],
      ["200 OK|3 charges", "plain"],
    ],
    say: "The agent sends GET /charges with an lsk_ token. Locksmith adds the Stripe key inside the gateway, Stripe answers, Locksmith takes the key off the answer, and the agent gets 200 OK.",
  },
  GitHub: {
    Icon: GitBranch,
    zones: ["No secrets on this side", "The key is used here"],
    pills: [
      ["git push|main", "agent"],
      ["push|signed by Locksmith", "key"],
      ["pushed|4e1c2d7", "plain"],
      ["pushed|4e1c2d7", "plain"],
    ],
    say: "The agent asks for git push. Locksmith signs the push inside the gateway, for a session a person started; GitHub accepts it and the agent gets the result.",
  },
  AWS: {
    Icon: Cloud,
    zones: ["Only a credential that expires", "The long-lived key stays here"],
    pills: [
      ["aws s3 ls|lsk_8f2a", "agent"],
      ["s3 ls|15-minute credential", "key"],
      ["200|3 buckets", "plain"],
      ["200 OK|3 buckets", "plain"],
    ],
    say: "The AWS CLI asks for access. Locksmith uses a narrow credential that expires in minutes; the long-lived key never leaves Locksmith, and the agent gets the result.",
  },
};

// Where each pill is over the loop: [offset, left %, scale, opacity]. Pills shrink into the keyhole at 50% and
// grow out of it.
const LEGS: [number, number, number, number][][] = [
  [
    [0, 13, 1, 0],
    [0.04, 20, 1, 1],
    [0.2, 44, 1, 1],
    [0.24, 50, 0.3, 0],
    [1, 50, 0.3, 0],
  ],
  [
    [0, 50, 0.3, 0],
    [0.27, 50, 0.3, 0],
    [0.31, 56, 1, 1],
    [0.46, 80, 1, 1],
    [0.5, 87, 1, 0],
    [1, 87, 1, 0],
  ],
  [
    [0, 87, 1, 0],
    [0.54, 87, 1, 0],
    [0.58, 80, 1, 1],
    [0.7, 56, 1, 1],
    [0.74, 50, 0.3, 0],
    [1, 50, 0.3, 0],
  ],
  [
    [0, 50, 0.3, 0],
    [0.77, 50, 0.3, 0],
    [0.81, 44, 1, 1],
    [0.94, 20, 1, 1],
    [0.98, 13, 1, 0],
    [1, 13, 1, 0],
  ],
];
// The gate unlocks twice, in time to be open as a call reaches the keyhole: as the call goes out and as the answer
// comes back. The mark's own unlock and lock each take about 0.8 s.
const OPEN: [number, number][] = [
  [0.1, 0.32],
  [0.6, 0.82],
];
const EASE = "cubic-bezier(0.65, 0, 0.35, 1)";
const loop = (el: Element, frames: Keyframe[]) =>
  el.animate(frames, { duration: T, iterations: Infinity, fill: "both" });

export function Flow({ service }: { service: string }) {
  const way = WAYS[service] ?? WAYS["Stripe API"]!;
  const root = useRef<HTMLElement>(null);
  const seen = useInView(root, { amount: 0.2 });
  const still = useStill();
  const runs = useRef<Animation[]>([]);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const list: Animation[] = [];
    el.querySelectorAll(".flow-pill").forEach((p, i) =>
      list.push(
        loop(
          p,
          LEGS[i]!.map(([offset, left, s, opacity]) => ({
            offset,
            left: `${left}%`,
            transform: `translate(-50%, -50%) scale(${s})`,
            opacity,
            easing: EASE,
          })),
        ),
      ),
    );
    // A soft halo lights while the gate is open.
    const light: Keyframe[] = [{ offset: 0, opacity: 0 }];
    for (const [o, c] of OPEN)
      light.push({ offset: o + 0.02, opacity: 0 }, { offset: (o + c) / 2, opacity: 1 }, { offset: c, opacity: 0 });
    light.push({ offset: 1, opacity: 0 });
    el.querySelectorAll(".flow-lit").forEach((l) => list.push(loop(l, light)));
    // The service, then the agent, light their edge as the call reaches them.
    const hit = (at: number): Keyframe[] => [
      { offset: 0, opacity: 0 },
      { offset: at, opacity: 0 },
      { offset: at + 0.03, opacity: 1 },
      { offset: at + 0.12, opacity: 0 },
      { offset: 1, opacity: 0 },
    ];
    const [toAgent, toService] = el.querySelectorAll(".flow-hit");
    if (toService) list.push(loop(toService, hit(0.47)));
    if (toAgent) list.push(loop(toAgent, hit(0.86)));
    runs.current = list;
    return () => list.forEach((a) => a.cancel());
  }, [way]);

  useEffect(() => {
    for (const a of runs.current) {
      if (still) {
        a.currentTime = T * 0.38;
        a.pause();
      } else if (seen) a.play();
      else a.pause();
    }
    // The mark follows the loop: open inside the windows above, locked outside them.
    if (still || !seen) return;
    let f = 0;
    const tick = () => {
      const t = runs.current[0]?.currentTime;
      const p = typeof t === "number" ? (t % T) / T : 0;
      setOpen(OPEN.some(([o, c]) => p >= o && p < c));
      f = requestAnimationFrame(tick);
    };
    f = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(f);
  }, [seen, still, way]);

  return (
    <figure ref={root} className="ways-path flow" role="img" aria-label={way.say}>
      <span className="flow-zone">{way.zones[0]}</span>
      <span className="flow-zone flow-keyed">{way.zones[1]}</span>
      <span className="flow-rail" />
      <span className="flow-rail flow-back" />
      {way.pills.map(([text, tone], i) => {
        const [lead, more] = text.split("|");
        return (
          <span key={i} className="flow-pill" data-tone={tone} data-back={i > 1 || undefined}>
            <b>{lead}</b>
            <span className="flow-more">{more}</span>
          </span>
        );
      })}
      <div className="flow-node flow-agent">
        <Bot aria-hidden="true" />
        Your agent
        <span className="flow-hit" />
      </div>
      <div className="flow-node flow-service">
        <way.Icon aria-hidden="true" />
        {service}
        <span className="flow-hit" />
      </div>
      <div className="flow-gate">
        <span className="flow-halo flow-lit" />
        <Mark size={136} open={open} className="flow-mark" />
        <span className="flow-name">Agent Gateway</span>
      </div>
    </figure>
  );
}
