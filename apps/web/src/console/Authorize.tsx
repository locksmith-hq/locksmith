// The Authorize page (change m2-hub-authorize): where an app signing in to the hub MCP gets the person's say on what it
// may do. Any MCP client opens <console>/connect with an OAuth request whose `resource` is the hub's MCP URL; the
// person picks the workspace, the projects and environments it may work in, and a level for each area of tools. Only
// what their role can authorize is shown. When the app asks again for more (step-up), the page opens with what it
// already has, the new request marked, and Authorize replaces the access with what is chosen now.
//
// The app's name in the request is the app's own word, so the page says so and never puts it in the heading; where the
// person goes back to is a fact, and is shown beside it.
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { AppearanceToggle, useAppearance } from "@locksmith-hq/ui/appearance";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Mark } from "@locksmith-hq/ui/mark";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Lock, ShieldAlert } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { ConnectOrg, ConnectRequest } from "./Connect";

export type Level = "none" | "view" | "change_only" | "change";

interface ConsentArea {
  area: string;
  title: string;
  summary: string;
  sensitive: boolean;
  levels: Level[];
}

export interface ConsentProject {
  id: string;
  name: string;
  environments: { id: string; name: string; production: boolean }[];
}

interface Place {
  project_id: string;
  environment_id: string;
}

export interface Consent {
  role: "owner" | "admin" | "member";
  areas: ConsentArea[];
  projects: ConsentProject[];
  requested: {
    levels: Record<string, Level>;
    environment_ids: string[];
    project_ids: string[];
  };
  current: {
    connection_id: string;
    levels: Record<string, Level>;
    places: Place[];
    expires_at: string;
  } | null;
}

export interface HubRequest extends ConnectRequest {
  resource: string;
  scope: string;
}

/** Reads the page's data in a workspace; `null` when the request is not for the hub (the agent Connect page then). */
export type LoadConsent = (orgId: string) => Promise<Consent | null>;
/** Sends the person's Authorize in the workspace they chose and returns where to go next. */
export type SendAuthorize = (
  orgId: string,
  body: { levels: Record<string, Level>; places: Place[] },
) => Promise<{ redirect_to: string }>;

const LEVEL_LABEL: Record<Level, string> = {
  none: "No access",
  view: "View",
  change_only: "Change only",
  change: "View and change",
};
const RANK: Record<Level, number> = {
  none: 0,
  view: 1,
  change_only: 1,
  change: 2,
};

/** The most of `want` that `levels` (what the role can authorize) allows. */
function clip(want: Level, levels: Level[]): Level {
  if (levels.includes(want)) return want;
  const lower = [...levels].reverse().find((l) => RANK[l] <= RANK[want] && l !== "change_only");
  return lower ?? "none";
}

type Preset = "view" | "developer" | "all" | "custom";
const PRESETS: {
  id: Exclude<Preset, "custom">;
  label: string;
  want: (area: string) => Level;
}[] = [
  { id: "view", label: "View everything", want: () => "view" },
  {
    id: "developer",
    label: "Developer",
    want: (area) => (area === "projects" || area === "secrets" ? "change" : "view"),
  },
  { id: "all", label: "Everything you can do", want: () => "change" },
];

function presetLevels(areas: ConsentArea[], want: (area: string) => Level): Record<string, Level> {
  return Object.fromEntries(areas.map((a) => [a.area, clip(want(a.area), a.levels)]));
}

/** What the page starts with: what the app already has, widened by what it asks for now. */
function initial(consent: Consent): {
  levels: Record<string, Level>;
  places: Set<string>;
  preset: Preset;
} {
  const asked = Object.keys(consent.requested.levels).length > 0;
  let levels: Record<string, Level>;
  let preset: Preset = "custom";
  if (!consent.current && !asked) {
    preset = "view";
    levels = presetLevels(consent.areas, () => "view");
  } else {
    levels = Object.fromEntries(
      consent.areas.map((a) => {
        const had = consent.current?.levels[a.area] ?? "none";
        const want = consent.requested.levels[a.area] ?? "none";
        return [a.area, clip(RANK[want] > RANK[had] ? want : had, a.levels)];
      }),
    );
  }
  const places = new Set<string>(consent.current?.places.map((p) => p.environment_id) ?? []);
  for (const id of consent.requested.environment_ids) places.add(id);
  for (const p of consent.projects)
    if (consent.requested.project_ids.includes(p.id)) for (const e of p.environments) places.add(e.id);
  return { levels, places, preset };
}

/** The environments the app asks for now and does not have yet, as "project (environment)". */
function newPlaces(consent: Consent): string[] {
  if (!consent.current) return [];
  const had = new Set(consent.current.places.map((p) => p.environment_id));
  const out: string[] = [];
  for (const p of consent.projects)
    for (const e of p.environments) {
      const asked = consent.requested.environment_ids.includes(e.id) || consent.requested.project_ids.includes(p.id);
      if (asked && !had.has(e.id)) out.push(`${p.name} (${e.name})`);
    }
  return out;
}

type Phase = { at: "loading" } | { at: "ask" } | { at: "sending" } | { at: "done" } | { at: "cancelled" };

export function Authorize({
  app,
  orgs,
  initialOrg,
  person,
  load,
  authorize,
  navigate = (u) => window.location.assign(u),
}: {
  /** What the app calls itself, and where the person goes back to. */
  app: Pick<ConnectRequest, "clientName" | "returnsTo">;
  orgs: ConnectOrg[];
  initialOrg?: string | undefined;
  person: string;
  load: LoadConsent;
  authorize: SendAuthorize;
  navigate?: (url: string) => void;
}) {
  const [appearance, setAppearance] = useAppearance();
  const [org, setOrg] = useState(initialOrg ?? orgs[0]?.id ?? "");
  const [consent, setConsent] = useState<Consent | null>(null);
  const [levels, setLevels] = useState<Record<string, Level>>({});
  const [places, setPlaces] = useState<Set<string>>(new Set());
  const [preset, setPreset] = useState<Preset>("custom");
  const [phase, setPhase] = useState<Phase>({ at: "loading" });
  const [failure, setFailure] = useState<string>();
  const chosen = orgs.find((o) => o.id === org);

  useEffect(() => {
    let live = true;
    setPhase({ at: "loading" });
    setFailure(undefined);
    load(org)
      .then((c) => {
        if (!live) return;
        if (!c) {
          setFailure("This app asked for something Locksmith does not offer here. Start again from your app.");
          setConsent(null);
          setPhase({ at: "ask" });
          return;
        }
        const start = initial(c);
        setConsent(c);
        setLevels(start.levels);
        setPlaces(start.places);
        setPreset(start.preset);
        setPhase({ at: "ask" });
      })
      .catch(() => {
        if (!live) return;
        setConsent(null);
        setFailure("Locksmith could not load this workspace. Try again, or pick another workspace.");
        setPhase({ at: "ask" });
      });
    return () => {
      live = false;
    };
  }, [org, load]);

  const fresh = useMemo(() => (consent ? newPlaces(consent) : []), [consent]);
  const again = !!consent?.current;
  const anyLevel = Object.values(levels).some((l) => l !== "none");
  const ready = !!consent && places.size > 0 && anyLevel && phase.at === "ask";

  const pick = (p: Preset) => {
    if (!consent || p === "custom") return;
    const def = PRESETS.find((x) => x.id === p);
    if (!def) return;
    setPreset(p);
    setLevels(presetLevels(consent.areas, def.want));
  };

  const toggleEnv = (id: string) => {
    const next = new Set(places);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setPlaces(next);
  };

  const toggleProject = (p: ConsentProject) => {
    const all = p.environments.every((e) => places.has(e.id));
    const next = new Set(places);
    for (const e of p.environments) {
      if (all) next.delete(e.id);
      else next.add(e.id);
    }
    setPlaces(next);
  };

  const send = async () => {
    if (!consent || !chosen) return;
    setFailure(undefined);
    setPhase({ at: "sending" });
    const chosenPlaces: Place[] = [];
    for (const p of consent.projects)
      for (const e of p.environments)
        if (places.has(e.id)) chosenPlaces.push({ project_id: p.id, environment_id: e.id });
    try {
      const out = await authorize(chosen.id, { levels, places: chosenPlaces });
      setPhase({ at: "done" });
      navigate(out.redirect_to);
    } catch {
      setPhase({ at: "ask" });
      setFailure("Locksmith could not authorize the app. Try again, or start again from your app.");
    }
  };

  const roleName = consent ? consent.role[0]!.toUpperCase() + consent.role.slice(1) : "";

  return (
    <main className="relative min-h-screen bg-[radial-gradient(60%_40%_at_50%_0%,color-mix(in_oklab,var(--brand)_12%,transparent),transparent_70%)] px-4 py-10 sm:px-6">
      <AppearanceToggle value={appearance} onValueChange={setAppearance} className="absolute top-4 right-4" />
      <header className="mx-auto flex max-w-[1080px] flex-col items-center gap-2 text-center">
        <Mark size={44} />
        <h1 className="m-0 mt-2 text-[22px] font-semibold text-balance">
          {again ? "Authorize more access to your Locksmith account" : "Authorize access to your Locksmith account"}
        </h1>
        <p className="m-0 max-w-[60ch] text-[15px] text-muted-foreground">
          Signed in as {person}
          {chosen && consent ? `, ${roleName} in ${chosen.name}` : ""}. Only authorize access if you trust this
          application.
        </p>
        <p className="m-0 flex max-w-[60ch] flex-wrap items-center justify-center gap-x-2 gap-y-1 text-sm">
          <span className="min-w-0 break-words">
            The app calls itself <bdi className="font-semibold">{app.clientName}</bdi> and returns you to{" "}
            <b>{app.returnsTo}</b>.
          </span>
          <Badge variant="outline" title="Any app can give itself any name. Check that you started this sign-in.">
            Name not verified
          </Badge>
        </p>
      </header>

      {phase.at === "cancelled" ? (
        <p className="mx-auto mt-8 max-w-[480px] text-center text-[15px] text-muted-foreground">
          Nothing was authorized. You can close this tab.
        </p>
      ) : phase.at === "done" ? (
        <p className="mx-auto mt-8 max-w-[480px] text-center text-[15px]" role="status">
          Authorized. Going back to the app now.
        </p>
      ) : (
        <>
          {again && fresh.length > 0 && (
            <div className="mx-auto mt-5 max-w-[1080px] rounded-xl border border-[var(--brand)] bg-[color-mix(in_oklab,var(--brand)_8%,transparent)] px-4 py-3 text-sm">
              <b>New request:</b> access to {fresh.join(", ")}. The access already authorized is shown below and stays
              as it is unless you change it.
            </div>
          )}
          <Card className="mx-auto mt-6 grid max-w-[1080px] gap-0 overflow-hidden rounded-[18px] p-0 shadow-md md:grid-cols-[340px_1fr]">
            <section
              aria-labelledby="where"
              className="flex flex-col gap-4 border-border p-6 max-md:border-b md:border-r"
            >
              <h2 id="where" className="m-0 text-sm font-semibold">
                Where it may work
              </h2>
              {orgs.length > 1 && (
                <label className="flex flex-col gap-1.5 text-sm font-medium">
                  Workspace
                  <Select value={org} onValueChange={setOrg}>
                    <SelectTrigger aria-label="Workspace" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {orgs.map((o) => (
                        <SelectItem key={o.id} value={o.id}>
                          {o.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </label>
              )}
              <p className="m-0 text-[13px] text-muted-foreground">
                Pick the projects and environments it may work in. Projects added later are not included until you
                authorize them too.
              </p>
              {consent?.projects.length === 0 && (
                <p className="m-0 text-sm text-muted-foreground">
                  You have no projects in this workspace yet. Authorize the app in a workspace with a project, or create
                  one first.
                </p>
              )}
              <ul className="m-0 flex list-none flex-col gap-2 p-0">
                {consent?.projects.map((p) => {
                  const on = p.environments.filter((e) => places.has(e.id)).length;
                  const state = on === 0 ? false : on === p.environments.length ? true : ("indeterminate" as const);
                  const isNew = fresh.some((f) => f.startsWith(`${p.name} (`));
                  return (
                    <li key={p.id} className="rounded-lg border border-border p-2.5">
                      <label className="flex items-center gap-2 text-sm font-medium">
                        <Checkbox
                          checked={state}
                          disabled={p.environments.length === 0}
                          onCheckedChange={() => toggleProject(p)}
                        />
                        {p.name}
                        {isNew && (
                          <Badge variant="outline" className="text-[11px]">
                            New
                          </Badge>
                        )}
                      </label>
                      {p.environments.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5 pl-6">
                          {p.environments.map((e) => {
                            const picked = places.has(e.id);
                            return (
                              <button
                                key={e.id}
                                type="button"
                                aria-pressed={picked}
                                onClick={() => toggleEnv(e.id)}
                                className={
                                  "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring " +
                                  (picked
                                    ? "border-[var(--brand)] bg-[color-mix(in_oklab,var(--brand)_12%,transparent)] text-foreground"
                                    : "border-border text-muted-foreground hover:text-foreground")
                                }
                              >
                                {e.production && <Lock aria-label="Production" className="size-3" />}
                                {e.name}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </section>

            <section aria-labelledby="what" className="flex min-w-0 flex-col gap-3 p-6">
              <div className="flex flex-wrap items-center gap-3">
                <h2 id="what" className="m-0 text-sm font-semibold">
                  This will allow access to
                </h2>
                {consent && (
                  <div className="flex flex-wrap gap-1.5 text-[13px] sm:ml-auto" role="group" aria-label="Presets">
                    {[
                      ...PRESETS.map((p) => ({
                        id: p.id as Preset,
                        label: p.label,
                      })),
                      { id: "custom" as Preset, label: "Custom" },
                    ].map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        aria-pressed={preset === p.id}
                        onClick={() => pick(p.id)}
                        className={
                          "rounded-full border px-2.5 py-1 outline-none focus-visible:ring-2 focus-visible:ring-ring " +
                          (preset === p.id
                            ? "border-foreground font-medium"
                            : "border-border text-muted-foreground hover:text-foreground")
                        }
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              {phase.at === "loading" && <p className="m-0 text-sm text-muted-foreground">Loading…</p>}
              {consent && (
                <ul className="m-0 list-none divide-y divide-border rounded-xl border border-border p-0">
                  {consent.areas.map((a) => (
                    <li key={a.area} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5">
                      <div className="min-w-[200px] flex-1">
                        <div className="flex items-center gap-2 text-sm font-medium">
                          {a.title}
                          {a.sensitive && (
                            <Badge variant="outline" className="gap-1 text-[11px] text-amber-700 dark:text-amber-400">
                              <ShieldAlert className="size-3" />
                              Sensitive
                            </Badge>
                          )}
                        </div>
                        <div className="text-[13px] text-muted-foreground">{a.summary}</div>
                      </div>
                      <ToggleGroup
                        type="single"
                        variant="outline"
                        size="sm"
                        spacing={0}
                        aria-label={a.title}
                        className="flex-nowrap max-sm:hidden"
                        value={levels[a.area] ?? "none"}
                        onValueChange={(v) => {
                          if (!v) return;
                          setPreset("custom");
                          setLevels({ ...levels, [a.area]: v as Level });
                        }}
                      >
                        {a.levels.map((l) => (
                          <ToggleGroupItem key={l} value={l} className="px-2.5 text-[13px] whitespace-nowrap">
                            {LEVEL_LABEL[l]}
                          </ToggleGroupItem>
                        ))}
                      </ToggleGroup>
                      {/* On a phone the levels do not fit in one row: the same choice as a list. */}
                      <Select
                        value={levels[a.area] ?? "none"}
                        onValueChange={(v) => {
                          setPreset("custom");
                          setLevels({ ...levels, [a.area]: v as Level });
                        }}
                      >
                        <SelectTrigger aria-label={`${a.title} access`} className="w-full sm:hidden">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {a.levels.map((l) => (
                            <SelectItem key={l} value={l}>
                              {LEVEL_LABEL[l]}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </li>
                  ))}
                </ul>
              )}
              <p className="m-0 text-[13px] text-muted-foreground">
                Values of secrets are never shared with the app. You can change or remove this access any time in
                Connect AI tools › Clients.
              </p>
              {failure && (
                <Alert variant="destructive">
                  <AlertTitle>Not authorized</AlertTitle>
                  <AlertDescription>{failure}</AlertDescription>
                </Alert>
              )}
              {consent && places.size === 0 && (
                <p className="m-0 text-[13px] text-muted-foreground">Pick at least one environment to continue.</p>
              )}
              <div className="mt-1 flex justify-end gap-2.5">
                <Button
                  variant="outline"
                  size="lg"
                  disabled={phase.at === "sending"}
                  onClick={() => setPhase({ at: "cancelled" })}
                >
                  Cancel
                </Button>
                <Button size="lg" disabled={!ready} onClick={() => void send()}>
                  {phase.at === "sending" ? "Authorizing…" : again ? "Authorize the new access" : "Authorize"}
                </Button>
              </div>
            </section>
          </Card>
        </>
      )}
    </main>
  );
}

/** The hub request in this page's address: the agent request plus `resource` and `scope`; `null` without a resource. */
export function readHubRequest(base: ConnectRequest, search: string): HubRequest | null {
  const q = new URLSearchParams(search);
  const resource = q.get("resource");
  if (!resource) return null;
  return { ...base, resource, scope: q.get("scope") ?? "" };
}
