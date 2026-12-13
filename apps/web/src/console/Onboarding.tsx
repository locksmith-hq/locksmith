// "Onboarding to Locksmith": the first steps of a workspace, in a small panel at the bottom right of every page for its
// owners and admins. It folds into a ring that shows how far they got, and it can be turned off for good. Each step
// ticks itself from what the workspace already holds (setupOf in Dashboard.tsx), so there is nothing to mark by hand.
import { Check, ChevronDown, X } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { ProgressRing } from "@locksmith-hq/ui/progress";
import { useEffect, useRef, useState, type AnimationEvent } from "react";
import { setupOf, type SetupStep } from "./Dashboard";
import { useClients } from "./pages/platform-store";
import { useLocked } from "./plans";
import * as seed from "./data";
import type { Agent, Member, Secret } from "./data";

/** How the panel is left in a workspace, in this browser: open, folded into the ring, or off for good. */
export type OnboardingState = "open" | "folded" | "off";

const KEY = "locksmith.console.onboarding";
// The steps already seen done, so a step that got done since is the one that animates.
const SEEN = "locksmith.console.onboarding-seen";

function read<T>(key: string, fallback: T): T {
  try {
    return (JSON.parse(localStorage.getItem(key) ?? "null") as T) ?? fallback;
  } catch {
    return fallback;
  }
}
function keep(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // a private window: it holds for this page only
  }
}

/** The panel's state in a workspace. The old Home card's Hide counts as off. */
export function onboardingState(workspace: string): OnboardingState {
  const hidden = read<string[]>("locksmith.console.setup-hidden", []);
  if (hidden.includes(workspace)) return "off";
  return read<Record<string, OnboardingState>>(KEY, {})[workspace] ?? "open";
}
function setOnboardingState(workspace: string, state: OnboardingState) {
  keep(KEY, { ...read<Record<string, OnboardingState>>(KEY, {}), [workspace]: state });
}

/** The workspace's steps, from the same facts as the Home page. */
export function useOnboardingSteps(i: { secrets: Secret[]; agents: Agent[]; members: Member[]; org: boolean }) {
  const [clients] = useClients();
  const noSso = useLocked("sso");
  return setupOf({
    secrets: i.secrets,
    agents: i.agents,
    clients: clients.length,
    members: i.members,
    scopeGrants: seed.agentScopeGrants.length,
    org: i.org && !seed.signInRules.personal,
    requireCode: seed.signInRules.require_email_code,
    canSend: seed.signInRules.canSend,
    sso: !noSso,
    ssoLogin: seed.account.login.kind === "sso",
  });
}

const two = (n: number) => String(n).padStart(2, "0");

// The panel is small, so each step gets a few words and a one-word action; the page it opens explains the rest.
const SHORT: Record<string, [string, string]> = {
  secret: ["Add a secret", "Add"],
  connect: ["Connect an AI tool", "Connect"],
  access: ["Give an agent access", "Grant"],
  invite: ["Invite a user", "Invite"],
  "sign-in": ["Turn on 2FA or SSO", "Set up"],
};
const short = (s: SetupStep) => SHORT[s.id] ?? [s.title, s.action];

export function Onboarding({
  workspace,
  steps,
  onState,
}: {
  workspace: string;
  steps: SetupStep[];
  /** Tells the shell where the panel is, so toasts sit above it. */
  onState?: (s: OnboardingState) => void;
}) {
  const [state, setState] = useState<OnboardingState>(() => onboardingState(workspace));
  // "leaving" plays the way out before the state changes: folding into the ring, or going for good.
  const [leaving, setLeaving] = useState<OnboardingState | null>(null);
  const [asking, setAsking] = useState(false);
  const seen = useRef(new Set(read<Record<string, string[]>>(SEEN, {})[workspace] ?? []));
  const [fresh, setFresh] = useState<string[]>([]);
  const done = steps.filter((s) => s.done).length;
  const all = done === steps.length;
  const next = steps.find((s) => !s.done);

  useEffect(() => {
    setState(onboardingState(workspace));
    seen.current = new Set(read<Record<string, string[]>>(SEEN, {})[workspace] ?? []);
  }, [workspace]);
  useEffect(() => onState?.(state), [state, onState]);
  // A step that got done since the panel last saw it: tick it with a flourish, once.
  const doneIds = steps.filter((s) => s.done).map((s) => s.id);
  const doneKey = doneIds.join(",");
  useEffect(() => {
    const now = doneKey ? doneKey.split(",") : [];
    const got = now.filter((id) => !seen.current.has(id));
    if (got.length === 0) return;
    // The first visit marks what was already done without a show.
    const first = seen.current.size === 0 && read<Record<string, string[]>>(SEEN, {})[workspace] === undefined;
    if (!first) setFresh(got);
    seen.current = new Set(now);
    keep(SEEN, { ...read<Record<string, string[]>>(SEEN, {}), [workspace]: now });
  }, [doneKey, workspace]);

  const go = (to: OnboardingState) => {
    setOnboardingState(workspace, to);
    setState(to);
    setLeaving(null);
    setAsking(false);
  };
  // Under reduced motion no animation runs, so the change happens at once.
  const still = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const leave = (to: OnboardingState) => (still() ? go(to) : setLeaving(to));
  const ended = (e: AnimationEvent) => {
    if (e.target === e.currentTarget && leaving) go(leaving);
  };

  if (state === "off") return null;
  const label = `${done} of ${steps.length} onboarding steps done`;

  if (state === "folded")
    return (
      <button
        type="button"
        className="onb-pill"
        data-all={all || undefined}
        aria-label={`Open onboarding to Locksmith, ${label}`}
        onClick={() => go("open")}
      >
        <ProgressRing value={(done / steps.length) * 100} size={22} label={label} tone={all ? "live" : undefined} />
        <span className="onb-pill-name">Onboarding</span>
        <span className="onb-count">
          {done}/{steps.length}
        </span>
      </button>
    );

  return (
    <aside
      className="onb"
      aria-labelledby="onb-title"
      data-leaving={leaving ?? undefined}
      data-all={all || undefined}
      onAnimationEnd={ended}
    >
      <div className="onb-scan" aria-hidden="true" />
      <header className="onb-head">
        <span className="onb-ring">
          <ProgressRing value={(done / steps.length) * 100} size={48} label={label} tone={all ? "live" : undefined} />
          <span className="onb-ring-n" aria-hidden="true">
            {done}/{steps.length}
          </span>
        </span>
        <span className="onb-titles">
          <h2 id="onb-title">Onboarding to Locksmith</h2>
          <span className="onb-sub">{all ? "All set" : `${done} of ${steps.length} done`}</span>
        </span>
        <span className="onb-tools">
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="Fold onboarding"
            title="Fold"
            onClick={() => leave("folded")}
          >
            <ChevronDown />
          </Button>
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="Turn off onboarding"
            title="Turn off"
            onClick={() => setAsking(true)}
          >
            <X />
          </Button>
        </span>
      </header>
      {asking ? (
        <div className="onb-ask" role="alertdialog" aria-labelledby="onb-ask-title">
          <p id="onb-ask-title">
            <b>Turn off onboarding?</b> It won't come back.
          </p>
          <div className="onb-ask-actions">
            <Button variant="outline" size="sm" onClick={() => setAsking(false)}>
              Keep it
            </Button>
            <Button size="sm" onClick={() => leave("off")}>
              Turn off
            </Button>
          </div>
        </div>
      ) : (
        <ol className="onb-steps">
          {steps.map((s, i) => (
            <li
              key={s.id}
              className="onb-step"
              data-done={s.done || undefined}
              data-next={s === next || undefined}
              data-fresh={fresh.includes(s.id) || undefined}
            >
              <span className="onb-mark" aria-hidden="true">
                {s.done ? <Check /> : two(i + 1)}
              </span>
              <span className="onb-step-body">
                <span className="onb-step-title" title={s.title}>
                  {short(s)[0]}
                  {s.done && <span className="sr-only"> (done)</span>}
                </span>
              </span>
              {!s.done && (
                <Button asChild variant={s === next ? "default" : "ghost"} size="sm" className="onb-go">
                  <a href={s.href} aria-label={s.action}>
                    {short(s)[1]}
                  </a>
                </Button>
              )}
            </li>
          ))}
        </ol>
      )}
      {all && !asking && (
        <footer className="onb-foot">
          <Button size="sm" onClick={() => leave("off")}>
            Finish
          </Button>
        </footer>
      )}
    </aside>
  );
}
