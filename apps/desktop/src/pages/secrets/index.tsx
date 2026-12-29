import { useEffect, useId, useState } from "react";
import { KeyRound } from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Input } from "@locksmith-hq/ui/input";
import { Item, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { useRead } from "../../lib/read";
import { asksIn, readEnvironments, readReach, type Environment, type Reach, type Use } from "./reads";

export const useCount = (): number | undefined => undefined;

const Failed = ({ error }: { error: string }) => (
  <Alert variant="destructive" className="mb-4">
    <AlertDescription>{error}</AlertDescription>
  </Alert>
);

const said = (uses: Use[], environmentAsks: boolean) =>
  uses.length
    ? uses.map((u) => (u.asks || environmentAsks ? `${u.agent} (asks first for some calls)` : u.agent)).join(", ")
    : "None of your agents";

const ALL = "all";

function List(p: { environments: Environment[]; one: boolean; reach: Reach; search: string }) {
  const { environments, one, reach, search } = p;
  const wanted = search.trim().toUpperCase();
  const groups = environments
    .map((e) => ({
      environment: e,
      secrets: reach.secrets
        .filter((s) => s.environment_id === e.id && s.name.toUpperCase().includes(wanted))
        .sort((a, b) => a.name.localeCompare(b.name)),
    }))
    .filter((g) => g.secrets.length);
  if (!groups.length)
    return wanted ? (
      <EmptyState kind="no-results" title="No secret has that name" />
    ) : (
      <EmptyState title={`No secrets in this ${one ? "environment" : "project"}`}>
        Add one in the console, or move a found key here.
      </EmptyState>
    );
  return groups.map(({ environment, secrets }) => (
    <section key={environment.id} className="mb-6" aria-label={environment.name}>
      <h2 className="mb-2 text-sm font-medium text-muted-foreground">{environment.name}</h2>
      <ul className="divide-y rounded-lg border">
        {secrets.map((s) => (
          <li key={s.id}>
            <Item size="sm">
              <ItemMedia variant="icon">
                <KeyRound />
              </ItemMedia>
              <ItemContent>
                <ItemTitle className="font-mono">{s.name}</ItemTitle>
                <ItemDescription>{said(reach.uses.get(s.id) ?? [], asksIn(environment))}</ItemDescription>
              </ItemContent>
              <span className="flex gap-1" aria-hidden>
                {(reach.uses.get(s.id) ?? []).slice(0, 4).map((u) => (
                  <AgentLogo key={u.agent} name={u.agent} />
                ))}
              </span>
            </Item>
          </li>
        ))}
      </ul>
    </section>
  ));
}

function Pick(p: {
  label: string;
  value: string;
  onPick: (id: string) => void;
  options: { id: string; name: string }[];
}) {
  return (
    <Select value={p.value} onValueChange={p.onPick}>
      <SelectTrigger aria-label={p.label} className="min-w-44">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {p.options.map((o) => (
          <SelectItem key={o.id} value={o.id}>
            {o.name}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

export function Page() {
  const id = useId();
  const { data, error } = useRead(readReach, ["access"]);
  const [picked, setPicked] = useState("");
  const [environment, setEnvironment] = useState(ALL);
  const [search, setSearch] = useState("");
  // Opens on a project that has something to show.
  const open =
    data?.projects.find((p) => p.id === picked) ??
    data?.projects.find((p) => data.secrets.some((s) => s.project_id === p.id)) ??
    data?.projects[0];
  const project = open?.id;
  const inside = useRead(async () => ({ project, all: project ? await readEnvironments(project) : [] }), ["access"]);
  const { again } = inside;
  useEffect(again, [project, again]);
  if (!data) return error ? <Failed error={error} /> : <Loader />;
  // Those of the project before are not shown while the next ones load.
  const environments = inside.data?.project === project ? inside.data?.all : undefined;
  const only = environments?.find((e) => e.id === environment);
  const failed = error ?? inside.error;
  return (
    <>
      {failed && <Failed error={failed} />}
      {open ? (
        <>
          <div className="mb-5 flex flex-wrap items-center gap-3">
            <Pick
              label="Project"
              value={open.id}
              onPick={(next) => {
                setPicked(next);
                setEnvironment(ALL);
              }}
              options={data.projects}
            />
            <Pick
              label="Environment"
              value={only?.id ?? ALL}
              onPick={setEnvironment}
              options={[{ id: ALL, name: "All environments" }, ...(environments ?? [])]}
            />
            <Input
              id={id}
              type="search"
              aria-label="Search secrets"
              placeholder="Search secrets"
              className="max-w-64"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          {environments ? (
            <List environments={only ? [only] : environments} one={!!only} reach={data} search={search} />
          ) : (
            !inside.error && <Loader />
          )}
        </>
      ) : (
        <EmptyState title="No secrets yet">The secrets your agents may use show here, by name.</EmptyState>
      )}
    </>
  );
}
