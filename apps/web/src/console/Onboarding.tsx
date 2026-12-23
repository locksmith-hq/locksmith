// "Locksmith Setup": the first steps of a workspace, in a small panel at the bottom right of every page for its
// owners and admins. It folds into a ring that shows how far they got, and it can be turned off for good. Each step
// ticks itself from what the workspace already holds (setupOf in Dashboard.tsx), so there is nothing to mark by hand.
// A step's button opens its page and walks through it with the kit's Tour: one spotlit part at a time, with a note.
import { Check, X } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ProgressRing } from "@locksmith-hq/ui/progress";
import type { TourStep } from "@locksmith-hq/ui/tour";
import { whenShown } from "./lazy";
import { useEffect, useRef, useState, type AnimationEvent, type CSSProperties } from "react";
import { setupOf, type SetupStep } from "./Dashboard";
import { useClients } from "./pages/platform-store";
import { useLocked } from "./plans";
import * as seed from "./data";
import type { Agent, Event, Member, Secret, Session } from "./data";
import { blankSetup, saveSetup, serverSetup, showingTrack } from "./setup-sync";

/** How the panel is left in a workspace, in this browser: open, folded into the ring, or off for good. */
export type OnboardingState = "open" | "folded" | "off";

const KEY = "locksmith.console.onboarding";
// The steps already seen done, so a step that got done since is the one that animates.
const SEEN = "locksmith.console.onboarding-seen";
// The workspaces whose audit log the viewer has opened.
const AUDIT = "locksmith.console.audit-seen";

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

// The chapter the panel shows in each workspace, so a finished one stays on screen until its owner moves on.
const CHAPTER = "locksmith.console.setup-chapter";

const hydrated = new Set<string>();
/**
 * Brings this browser's copy in line with the server's, once per workspace and page load. The server wins; when it
 * has nothing yet, what this browser already has is sent up, so progress made before the server kept it is not lost.
 */
function hydrate(workspace: string, track: SetupTrack) {
  showingTrack(track);
  if (hydrated.has(workspace)) return;
  hydrated.add(workspace);
  const s = serverSetup();
  if (!s) return;
  if (blankSetup(s)) {
    const chapter = read<Record<string, number>>(CHAPTER, {})[workspace];
    const celebrated = read<Record<string, string[]>>(SEEN, {})[workspace] ?? [];
    const panel = onboardingState(workspace);
    const audit = read<string[]>(AUDIT, []).includes(workspace);
    if (panel !== "open" || chapter || celebrated.length || audit)
      saveSetup({
        panel,
        chapter: chapter ?? 0,
        celebrated,
        audit_opened: audit || undefined,
      });
    return;
  }
  keep(KEY, { ...read<Record<string, OnboardingState>>(KEY, {}), [workspace]: s.panel });
  keep(CHAPTER, { ...read<Record<string, number>>(CHAPTER, {}), [workspace]: s.chapter });
  // Only when the server has some: an empty list would make every done step celebrate as new.
  const seen = read<Record<string, string[]>>(SEEN, {})[workspace] ?? [];
  if (s.celebrated.length)
    keep(SEEN, { ...read<Record<string, string[]>>(SEEN, {}), [workspace]: [...new Set([...seen, ...s.celebrated])] });
  const audit = read<string[]>(AUDIT, []);
  if (s.audit_opened_at && !audit.includes(workspace)) keep(AUDIT, [...audit, workspace]);
}

/** The panel's state in a workspace. The old Home card's Hide counts as off. */
export function onboardingState(workspace: string): OnboardingState {
  const hidden = read<string[]>("locksmith.console.setup-hidden", []);
  if (hidden.includes(workspace)) return "off";
  return read<Record<string, OnboardingState>>(KEY, {})[workspace] ?? "open";
}
/** On a phone the open panel would cover the page, so it starts as its pill there; tapping the pill opens it. */
function shownState(workspace: string): OnboardingState {
  const s = onboardingState(workspace);
  const phone = typeof matchMedia === "function" && matchMedia("(max-width: 640px)").matches;
  return s === "open" && phone ? "folded" : s;
}
/** The open page's address, without its query. */
const pageNow = () => location.hash.split("?")[0] ?? "";
const isHome = (page: string) => page === "" || page === "#/" || page === "#/home";
function setOnboardingState(workspace: string, state: OnboardingState) {
  keep(KEY, { ...read<Record<string, OnboardingState>>(KEY, {}), [workspace]: state });
  saveSetup({ panel: state });
}
function setChapter(workspace: string, n: number) {
  keep(CHAPTER, { ...read<Record<string, number>>(CHAPTER, {}), [workspace]: n });
  saveSetup({ chapter: n });
}

/** The workspace's setup steps, from what it holds. */
export function useOnboardingSteps(i: {
  workspace: string;
  secrets: Secret[];
  agents: Agent[];
  sessions: number;
  members: Member[];
}) {
  const [clients] = useClients();
  const noSso = useLocked("sso");
  const [auditSeen, setAuditSeen] = useState(() => {
    hydrate(i.workspace, "workspace");
    return read<string[]>(AUDIT, []).includes(i.workspace);
  });
  useEffect(() => {
    const look = () => {
      const seen = read<string[]>(AUDIT, []);
      if (!location.hash.startsWith("#/activity")) return setAuditSeen(seen.includes(i.workspace));
      if (!seen.includes(i.workspace)) {
        keep(AUDIT, [...seen, i.workspace]);
        saveSetup({ audit_opened: true });
      }
      setAuditSeen(true);
    };
    look();
    addEventListener("hashchange", look);
    return () => removeEventListener("hashchange", look);
  }, [i.workspace]);
  return setupOf({
    projects: seed.projects,
    secrets: i.secrets,
    agents: i.agents,
    clients: clients.length,
    sessions: i.sessions,
    connections: seed.connections.length,
    members: i.members,
    scopeGrants: seed.agentScopeGrants.length,
    requireCode: seed.signInRules.require_email_code,
    canSend: seed.signInRules.canSend,
    sso: !noSso,
    ssoLogin: seed.account.login.kind === "sso",
    auditSeen,
  });
}

/** Which chapters the panel shows: the workspace's setup for owners and admins, or a member's own first steps. */
export type SetupTrack = "workspace" | "member" | "viewer";

// The pages a member's step asks them to open; opening one is what gets the step done.
const VISITED = "locksmith.console.setup-visited";
const VISITS: [prefix: string, id: string][] = [
  ["#/projects", "projects"],
  ["#/secrets", "secrets-seen"],
  ["#/access/sessions", "sessions-seen"],
];

/** The member steps this user has opened, in this workspace; a step the server already celebrated counts too. */
function useVisits(workspace: string, track: SetupTrack) {
  const mine = () =>
    new Set([
      ...(read<Record<string, string[]>>(VISITED, {})[workspace] ?? []),
      ...(read<Record<string, string[]>>(SEEN, {})[workspace] ?? []),
    ]);
  const [visits, setVisits] = useState(() => {
    hydrate(workspace, track);
    return mine();
  });
  useEffect(() => {
    const look = () => {
      const hit = VISITS.find(([prefix]) => location.hash.startsWith(prefix))?.[1];
      const all = read<Record<string, string[]>>(VISITED, {});
      const list = all[workspace] ?? [];
      if (hit && !list.includes(hit)) keep(VISITED, { ...all, [workspace]: [...list, hit] });
      setVisits(mine());
    };
    look();
    addEventListener("hashchange", look);
    return () => removeEventListener("hashchange", look);
  }, [workspace]);
  return visits;
}

/** What a member's steps are made of. `write`: they can add secrets to at least one project. */
export interface MemberSetupInput {
  write: boolean;
  /** They saved a version of a secret (the audit log names them). */
  wroteSecret: boolean;
  agents: number;
  sessions: number;
  /** They are asked for a code at every sign-in, or sign in with single sign-on. */
  twoFactor: boolean;
  /** This Locksmith can send email, or they use single sign-on: 2FA is something they can turn on. */
  canTwoFactor: boolean;
  visited: (id: string) => boolean;
}

/** A member's own first steps. A member who can only view gets the short track: look around, then turn on 2FA. */
export function memberSetupOf(i: MemberSetupInput): SetupStep[] {
  const step = (id: string, title: string, href: string, action: string, done: boolean): SetupStep => ({
    id,
    title,
    href,
    action,
    done,
  });
  const steps = [step("projects", "Open your projects", "#/projects", "Open", i.visited("projects"))];
  if (i.write) steps.push(step("secret", "Add a secret", "#/secrets", "Add", i.wroteSecret));
  else steps.push(step("secrets-seen", "See the secrets you can use", "#/secrets", "Open", i.visited("secrets-seen")));
  if (i.write)
    steps.push(
      step("connect", "Connect your AI tool", "#/mcp", "Connect", i.agents > 0),
      step("call", "Make a first gateway call", "#/access/sessions", "Watch", i.sessions > 0),
    );
  if (i.canTwoFactor) steps.push(step("two-factor", "Turn on 2FA", "#/account", "Turn on", i.twoFactor));
  if (i.write)
    steps.push(step("sessions-seen", "See your sessions", "#/access/sessions", "Open", i.visited("sessions-seen")));
  return steps;
}

/**
 * The member track for anyone who can write in a project, or who has no project yet (their first role is still to
 * come); the short viewer track only for someone who can only view.
 */
export function memberTrackOf(roles: (string | null | undefined)[]): "member" | "viewer" {
  const held = roles.filter(Boolean);
  return held.length === 0 || held.some((r) => r === "Admin" || r === "Developer") ? "member" : "viewer";
}

/**
 * What this member did themselves, so a step is never ticked by someone else's work: their own agents (a sample row
 * without a profile counts), those agents' sessions, and a secret version the audit log says they saved.
 */
export function ownWork(i: {
  email: string;
  agents: Agent[];
  sessions: Session[];
  events: Event[];
  nameOf: (ref: string) => string;
}) {
  const mine = i.agents.filter((a) => !a.profile || a.profile.person?.email === i.email);
  const names = new Set(mine.map((a) => a.name));
  return {
    agents: mine.length,
    sessions: i.sessions.filter((s) => names.has(s.agent)).length,
    wroteSecret: i.events.some((e) => e.label === "secret.version_created" && i.nameOf(e.actor) === i.email),
  };
}

/** A member's steps, from what they did and the pages they opened. */
export function useMemberSteps(i: Omit<MemberSetupInput, "visited"> & { workspace: string }) {
  const visits = useVisits(i.workspace, i.write ? "member" : "viewer");
  return memberSetupOf({ ...i, visited: (id) => visits.has(id) });
}

const two = (n: number) => String(n).padStart(2, "0");

// The page's header (what it is) and its main actions (what to do), the same on every page.
const HEAD = 'main [data-slot="page-header"]';
const ACT = 'main [data-tour="actions"]';
const REQUIRE_2FA = 'main [role="switch"][aria-label="Require 2FA"]';
/** The targets that are the button to press. The others are whole areas, whose filters and row actions are not it. */
const PRESSED = new Set([ACT, REQUIRE_2FA]);
const Tour = whenShown(() => import("@locksmith-hq/ui/tour").then((m) => m.Tour), null);
const at = (target: string, title: string, body: string): TourStep => ({ target, title, body });

/** What each step's tour points at on its page, in a few words each. */
const TOURS: Record<string, TourStep[]> = {
  project: [
    at(HEAD, "Projects", "One project per app or service. Each keeps its secrets apart."),
    at(ACT, "New project", "Create one. It gets your default environments."),
  ],
  environments: [
    at(HEAD, "Environments", "Every new project gets these."),
    at(ACT, "Production", "Open one to mark it as production. Agents then need an owner's say to use it."),
  ],
  secret: [
    at(HEAD, "Secrets", "Values are sealed in your browser. The server never reads them."),
    at(ACT, "Add a secret", "Paste a value or import a .env file."),
  ],
  connect: [
    at(HEAD, "AI tools", "Connect Claude, Cursor or any MCP client."),
    at(ACT, "Connect", "Pick your tool and follow its steps."),
  ],
  access: [
    at(HEAD, "Grants", "A grant says which secrets an agent may use, and for how long."),
    at(ACT, "Give access", "Pick agents, then keys, environments or whole projects."),
  ],
  call: [
    at(HEAD, "Sessions", "The gateway makes the call for the agent. It never sees the value."),
    at('main [data-slot="session-card"]', "Every call", "Each session lands here. Revoke it at any time."),
  ],
  sync: [
    at(HEAD, "Connections", "Sync secrets to the services that run your code."),
    at(ACT, "Add a connection", "Pick a service. It is tested before it is saved."),
  ],
  invite: [
    at(HEAD, "Users", "Everyone who can sign in to this workspace."),
    at(ACT, "Invite", "Invite many users at once, with one role for all or one each."),
  ],
  "sign-in": [
    at(HEAD, "Authentication", "Sign-in methods and 2FA for everyone in this workspace."),
    at(REQUIRE_2FA, "Require 2FA", "Turn it on here."),
  ],
  audit: [
    at(HEAD, "Audit log", "Every change and every agent call. Any edit to the log shows."),
    at('main table, main ol, main [data-slot="empty"]', "Each event", "Filter by user, agent or area."),
  ],
};

/** The setup in short chapters, shown one at a time: a few steps each, so the list never gets long. */
// Each chapter has its own colour from the Locksmith palette (console.css `.onb[data-tone]`): brand, agent, info.
type Chapter = { name: string; tone: string; steps: string[] };
const CHAPTERS: Record<SetupTrack, Chapter[]> = {
  workspace: [
    { name: "Getting started", tone: "brand", steps: ["project", "environments", "secret"] },
    { name: "Connect your agents", tone: "agent", steps: ["connect", "access", "call"] },
    { name: "Run it as a team", tone: "info", steps: ["sync", "invite", "sign-in", "audit"] },
  ],
  member: [
    { name: "Getting started", tone: "brand", steps: ["projects", "secret"] },
    { name: "Connect your agents", tone: "agent", steps: ["connect", "call"] },
    { name: "Stay secure", tone: "info", steps: ["two-factor", "sessions-seen"] },
  ],
  viewer: [{ name: "Getting started", tone: "brand", steps: ["projects", "secrets-seen", "two-factor"] }],
};
/** The chapters of these steps, each with only the steps this workspace has. */
function chaptersOf(steps: SetupStep[], track: SetupTrack) {
  return CHAPTERS[track]
    .map((c) => ({
      name: c.name,
      tone: c.tone,
      steps: c.steps.flatMap((id) => steps.filter((s) => s.id === id)),
    }))
    .filter((c) => c.steps.length > 0);
}

export function Onboarding({
  workspace,
  steps,
  track = "workspace",
  onHeight,
}: {
  /** Where its progress is kept: the workspace, and for a member's track the workspace and the track. */
  workspace: string;
  steps: SetupStep[];
  track?: SetupTrack;
  /** Tells the shell how tall the panel or its pill is (0 when off), so toasts sit above it. */
  onHeight?: (px: number) => void;
}) {
  const [state, setState] = useState<OnboardingState>(() => {
    hydrate(workspace, track);
    return shownState(workspace);
  });
  // The open panel would cover the bottom right of whatever the viewer works on, so it stands open on Home only. On any
  // other page it is its ring, until they open it there.
  const [page, setPage] = useState(pageNow);
  const [openedOn, setOpenedOn] = useState<string | null>(null);
  useEffect(() => {
    const moved = () => {
      const to = pageNow();
      setPage(to);
      setOpenedOn((on) => (on === to ? on : null));
    };
    addEventListener("hashchange", moved);
    return () => removeEventListener("hashchange", moved);
  }, []);
  // On Home it folds too once the reader scrolls on, so it never sits on the charts and lists further down.
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    // The page scrolls inside the shell's work area; on a phone the window does.
    const look = () => setScrolled((document.querySelector(".work")?.scrollTop ?? 0) + window.scrollY > 120);
    look();
    const how = { capture: true, passive: true };
    document.addEventListener("scroll", look, how);
    return () => document.removeEventListener("scroll", look, how);
  }, []);
  const view: OnboardingState = state === "open" && (!isHome(page) || scrolled) && openedOn !== page ? "folded" : state;
  // "leaving" plays the way out before the state changes: folding into the ring, or going for good.
  const [leaving, setLeaving] = useState<OnboardingState | null>(null);
  // With "Do not show again" ticked, closing turns it off for good instead of folding it into the ring.
  const [never, setNever] = useState(false);
  const seen = useRef(new Set(read<Record<string, string[]>>(SEEN, {})[workspace] ?? []));
  const [fresh, setFresh] = useState<string[]>([]);
  // The step whose tour is running, if any.
  const [touring, setTouring] = useState<{ id: string; steps: TourStep[] } | null>(null);
  const done = steps.filter((s) => s.done).length;
  const all = done === steps.length;
  // It stays until most of the setup is done; from then on it can be finished.
  const most = done >= Math.ceil(steps.length * 0.8);
  const chapters = chaptersOf(steps, track);
  const firstOpen = Math.max(
    0,
    chapters.findIndex((c) => c.steps.some((s) => !s.done)),
  );
  const [picked, setPicked] = useState<number | undefined>(() => read<Record<string, number>>(CHAPTER, {})[workspace]);
  // The stored chapter until it is finished and its owner moves on; never one past the first that is still open.
  const at = Math.min(picked ?? firstOpen, chapters.length - 1, all ? chapters.length - 1 : firstOpen);
  const chapter = chapters[at] ?? { name: "", tone: "brand", steps: [] };
  // The first visit pins the chapter it opens on, so finishing it shows its end before the next one.
  useEffect(() => {
    if (picked !== undefined) return;
    setChapter(workspace, firstOpen);
    setPicked(firstOpen);
  }, [picked, firstOpen, workspace]);
  const chapterDone = chapter.steps.every((s) => s.done);
  const moveOn = () => {
    const to = chapters.findIndex((c, k) => k > at && c.steps.some((s) => !s.done));
    const n = to < 0 ? chapters.length - 1 : to;
    setChapter(workspace, n);
    setPicked(n);
  };
  const next = chapter.steps.find((s) => !s.done);

  useEffect(() => {
    hydrate(workspace, track);
    setState(shownState(workspace));
    setPicked(read<Record<string, number>>(CHAPTER, {})[workspace]);
    seen.current = new Set(read<Record<string, string[]>>(SEEN, {})[workspace] ?? []);
  }, [workspace]);
  const box = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const el = box.current;
    if (!el || state === "off") {
      onHeight?.(0);
      return;
    }
    onHeight?.(el.offsetHeight);
    if (typeof ResizeObserver !== "function") return;
    const ro = new ResizeObserver(() => onHeight?.(el.offsetHeight));
    ro.observe(el);
    return () => ro.disconnect();
  }, [state, view, onHeight]);
  // A step that got done since the panel last saw it: tick it with a flourish, once.
  const doneIds = steps.filter((s) => s.done).map((s) => s.id);
  const doneKey = doneIds.join(",");
  useEffect(() => {
    const now = doneKey ? doneKey.split(",") : [];
    // The first visit records what was already done, without a show, even when that is nothing.
    const first = read<Record<string, string[]>>(SEEN, {})[workspace] === undefined;
    const got = now.filter((id) => !seen.current.has(id));
    if (!first && got.length === 0) return;
    if (!first) setFresh(got);
    seen.current = new Set(now);
    keep(SEEN, { ...read<Record<string, string[]>>(SEEN, {}), [workspace]: now });
    if (got.length) saveSetup({ celebrated: got });
  }, [doneKey, workspace]);

  const go = (to: OnboardingState) => {
    setOnboardingState(workspace, to);
    setState(to);
    setLeaving(null);
  };
  // Under reduced motion no animation runs, so the change happens at once.
  const still = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const leave = (to: OnboardingState) => (still() ? go(to) : setLeaving(to));
  const ended = (e: AnimationEvent) => {
    if (e.target === e.currentTarget && leaving) go(leaving);
  };

  // A spotlit button is there to be used: pressing it ends the tour, so its dimmed layer never covers what the button
  // opened (a dialog, a panel, another page).
  useEffect(() => {
    if (!touring) return;
    const pressed = (e: MouseEvent) => {
      const control = e.target instanceof Element ? e.target.closest("button, a, [role=switch]") : null;
      if (
        !control ||
        !touring.steps.some((s) => PRESSED.has(s.target) && document.querySelector(s.target)?.contains(control))
      )
        return;
      saveSetup({ tours: [touring.id] });
      setTouring(null);
    };
    document.addEventListener("click", pressed, true);
    return () => document.removeEventListener("click", pressed, true);
  }, [touring]);

  const tour = touring && (
    <Tour
      key={touring.id}
      open
      steps={touring.steps}
      onClose={(finished) => {
        // Only a tour played to the end counts as watched.
        if (finished) saveSetup({ tours: [touring.id] });
        setTouring(null);
      }}
    />
  );
  const show = (s: SetupStep) => {
    if (location.hash !== s.href) location.hash = s.href;
    // Start once the page has loaded and its first spotlit part is on screen, so the tour never points at a skeleton.
    // It waits for every spotlit part; one the page still does not show after 5 seconds (an empty list, a plan
    // without the feature) is left out of the tour.
    const all = TOURS[s.id] ?? [];
    const until = Date.now() + 5000;
    const shown = (t: TourStep) => {
      const el = document.querySelector(t.target);
      return el !== null && el.getBoundingClientRect().height > 0;
    };
    const ready = () => {
      const loading = document.querySelector('main[aria-busy="true"], main [data-slot="skeleton"]');
      if ((all.length > 0 && all.every(shown) && !loading) || Date.now() > until) {
        const steps = all.filter(shown);
        if (steps.length) setTouring({ id: s.id, steps });
      } else requestAnimationFrame(ready);
    };
    requestAnimationFrame(ready);
  };

  if (state === "off") return null;
  // The ring follows the open chapter, and turns from brand to green as the chapter gets done.
  const inChapter = chapter.steps.filter((x) => x.done).length;
  const share = chapter.steps.length ? inChapter / chapter.steps.length : 1;
  const label = `${inChapter} of ${chapter.steps.length} steps of ${chapter.name} done`;
  const ring = (size: number) => (
    <ProgressRing
      value={share * 100}
      size={size}
      label={label}
      style={{ "--tone": `color-mix(in oklab, var(--live) ${Math.round(share * 100)}%, var(--onb))` } as CSSProperties}
    />
  );

  if (view === "folded")
    return (
      <>
        {tour}
        <Button
          ref={(el: HTMLButtonElement | null) => {
            box.current = el;
          }}
          variant="outline"
          className="onb-pill"
          data-tone={chapter.tone}
          data-all={all || undefined}
          aria-label={`Open Locksmith Setup, ${label}`}
          title={all ? "All set" : `${chapter.name}: ${inChapter}/${chapter.steps.length}`}
          onClick={() => {
            setOpenedOn(pageNow());
            go("open");
          }}
        >
          {/* Folded, the setup is only its ring; the name and count are in its tooltip and label. */}
          {ring(22)}
        </Button>
      </>
    );

  return (
    <>
      {tour}
      <aside
        ref={box}
        className="onb"
        data-tone={chapter.tone}
        aria-labelledby="onb-title"
        data-leaving={leaving ?? undefined}
        data-all={all || undefined}
        onAnimationEnd={ended}
      >
        <div className="onb-scan" aria-hidden="true" />
        <header className="onb-head">
          <span className="onb-ring">{ring(28)}</span>
          <span className="onb-titles">
            <h2 id="onb-title">{all ? "All set" : chapter.name}</h2>
            <span className="onb-sub">
              Setup · chapter {at + 1} of {chapters.length}
            </span>
          </span>
          <Button
            variant="ghost"
            size="icon-sm"
            className="onb-close"
            aria-label={never ? "Close Locksmith Setup for good" : "Close Locksmith Setup"}
            title={never ? "Close for good" : "Close"}
            onClick={() => leave(never ? "off" : "folded")}
          >
            <X />
          </Button>
        </header>
        <div className="onb-chapters" aria-label={`Chapter ${at + 1} of ${chapters.length}`} role="img">
          {chapters.map((c, k) => (
            <span
              key={c.name}
              title={c.name}
              data-done={c.steps.every((x) => x.done) || undefined}
              data-here={k === at || undefined}
            />
          ))}
        </div>
        {chapterDone ? (
          <div className="onb-cleared" data-all={all || undefined}>
            <span className="onb-cleared-mark" aria-hidden="true">
              <Check />
            </span>
            <span className="onb-cleared-text">
              <strong>{all ? "Setup complete" : `${chapter.name} done`}</strong>
              {!all && chapters[at + 1] && <span>Next: {chapters[at + 1]!.name}</span>}
            </span>
            {!all && (
              <Button size="xs" onClick={moveOn}>
                Continue
              </Button>
            )}
          </div>
        ) : (
          <ol className="onb-steps" key={chapter.name}>
            {chapter.steps.map((s, i) => (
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
                    {s.title}
                    {s.done && <span className="sr-only"> (done)</span>}
                  </span>
                </span>
                {!s.done && (
                  <Button
                    variant={s === next ? "default" : "ghost"}
                    size="xs"
                    className="onb-go"
                    aria-label={`${s.action}: ${s.title}`}
                    onClick={() => show(s)}
                  >
                    {s.action}
                  </Button>
                )}
              </li>
            ))}
          </ol>
        )}
        <footer className="onb-foot">
          <label className="onb-never">
            <Checkbox checked={never} onCheckedChange={(c) => setNever(c === true)} />
            Don't show again
          </label>
          {(all || (most && at === chapters.length - 1)) && (
            <Button size="sm" onClick={() => leave("off")}>
              Finish
            </Button>
          )}
        </footer>
      </aside>
    </>
  );
}
