import { Badge } from "@locksmith-hq/ui/badge";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@locksmith-hq/ui/command";
import { FolderOpen, KeyRound, Layers } from "lucide-react";
import { projects, type Project, type Secret } from "./data";

export const isProduction = (project: string, env: string | null) =>
  env !== null && (projects.find((x) => x.id === project)?.prod.includes(env) ?? false);

/** What a grant can cover: one key, every secret of one environment, or every secret of a whole project. */
export interface Target {
  /** `key:<secret id>`, `env:<project>/<env>` or `project:<project>`. */
  value: string;
  project: string;
  env: string | null;
  secret: Secret | null;
}

/** A target from its value, or null when it names nothing the console knows. */
export function targetFrom(value: string, secrets: Secret[]): Target | null {
  if (value.startsWith("key:")) {
    const s = secrets.find((x) => x.id === value.slice(4));
    return s ? { value, project: s.project, env: s.env, secret: s } : null;
  }
  if (value.startsWith("env:")) {
    const [project, ...rest] = value.slice(4).split("/");
    const env = rest.join("/");
    return projects.some((p) => p.id === project && p.envs.includes(env))
      ? { value, project: project!, env, secret: null }
      : null;
  }
  const project = value.slice("project:".length);
  return projects.some((p) => p.id === project) ? { value, project, env: null, secret: null } : null;
}

/** A target in words, for the summary: "STRIPE_KEY in api/production", "all secrets in production of api". */
export function describe(t: Target) {
  if (t.secret) return `${t.secret.name} in ${t.project}/${t.env}`;
  if (t.env) return `all secrets in ${t.env} of ${t.project}`;
  return `all secrets in ${t.project}`;
}

/** Whether a target reaches a production environment (a whole project does when it has one). */
export const touchesProduction = (t: Target) =>
  t.env ? isProduction(t.project, t.env) : (projects.find((p) => p.id === t.project)?.prod.length ?? 0) > 0;

/** The key, environment or project a grant would cover, as one row: icon, name and where it lives. */
export function TargetRow({ t }: { t: Target }) {
  const prod = touchesProduction(t);
  return (
    <>
      <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
        {t.secret ? (
          <KeyRound className="size-4" />
        ) : t.env ? (
          <Layers className="size-4" />
        ) : (
          <FolderOpen className="size-4" />
        )}
      </span>
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className={`truncate font-semibold text-foreground ${t.secret ? "mono" : ""}`}>
          {t.secret ? t.secret.name : t.env ? `All secrets in ${t.env}` : "All secrets in every environment"}
        </span>
        <span className="small truncate font-normal text-muted-foreground">
          {t.secret
            ? `${t.project} / ${t.env}`
            : t.env
              ? `${t.project} · new secrets included`
              : `${t.project} · new environments and secrets included`}
        </span>
      </span>
      {prod && <Badge className="tag-prod">Production</Badge>}
    </>
  );
}

/** Search that matches only when every typed word is in the row's words (the default fuzzy match is too loose here). */
export const everyWord = (value: string, search: string, keywords?: string[]) => {
  const hay = `${value} ${(keywords ?? []).join(" ")}`.toLowerCase();
  return search
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w))
    ? 1
    : 0;
};

const whereOf = (s: Secret) => `${s.project}/${s.env}/${s.name}`;

/** A search over whole projects, whole environments and single keys. What is picked already is not offered again. */
export function TargetPicker({
  among,
  secrets,
  picked,
  onPick,
  required,
  listClass,
}: {
  /** The projects on offer, with their environments. */
  among: readonly Project[];
  secrets: readonly Secret[];
  /** The values picked so far (`Target.value`). */
  picked: readonly string[];
  onPick: (value: string) => void;
  required?: boolean;
  /** How tall the list may grow. */
  listClass: string;
}) {
  const groups = [
    {
      heading: "Whole projects",
      rows: among.map((p) => ({
        t: { value: `project:${p.id}`, project: p.id, env: null, secret: null },
        words: `${p.id} all secrets every environment project`,
      })),
    },
    {
      heading: "Whole environments",
      rows: among.flatMap((p) =>
        p.envs.map((env) => ({
          t: { value: `env:${p.id}/${env}`, project: p.id, env, secret: null },
          words: `${p.id} ${env} all secrets environment`,
        })),
      ),
    },
    {
      heading: "Keys",
      rows: [...secrets]
        .sort((x, y) => whereOf(x).localeCompare(whereOf(y)))
        .map((s) => ({
          t: { value: `key:${s.id}`, project: s.project, env: s.env, secret: s },
          words: `${s.name} ${s.project} ${s.env} key`,
        })),
    },
  ].map((g) => ({ ...g, rows: g.rows.filter((r) => !picked.includes(r.t.value)) }));
  return (
    <Command
      label="Search keys, environments and projects"
      filter={everyWord}
      className="h-auto rounded-md border shadow-none"
    >
      <CommandInput aria-required={required} placeholder="Search keys, environments and projects" />
      <CommandList className={listClass}>
        <CommandEmpty>Nothing matches.</CommandEmpty>
        {groups.map(
          (g) =>
            g.rows.length > 0 && (
              <CommandGroup key={g.heading} heading={g.heading}>
                {g.rows.map(({ t, words }) => (
                  <CommandItem
                    key={t.value}
                    value={t.value}
                    keywords={[words]}
                    onSelect={() => onPick(t.value)}
                    className="gap-3"
                  >
                    <TargetRow t={t} />
                  </CommandItem>
                ))}
              </CommandGroup>
            ),
        )}
      </CommandList>
    </Command>
  );
}
