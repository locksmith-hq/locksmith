import { useId, useState } from "react";
import { KeyRound } from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Input } from "@locksmith-hq/ui/input";
import { Item, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { useRead } from "../../lib/read";
import { asksIn, readEnvironments, readReach, type Reach, type Use } from "./reads";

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

function Environments({ project, reach, search }: { project: string; reach: Reach; search: string }) {
  const { data, error } = useRead(() => readEnvironments(project), ["access"]);
  if (!data) return error ? <Failed error={error} /> : <Loader />;
  const wanted = search.trim().toUpperCase();
  const groups = data
    .map((e) => ({
      environment: e,
      secrets: reach.secrets
        .filter((s) => s.environment_id === e.id && s.name.toUpperCase().includes(wanted))
        .sort((a, b) => a.name.localeCompare(b.name)),
    }))
    .filter((g) => g.secrets.length);
  return (
    <>
      {error && <Failed error={error} />}
      {!groups.length &&
        (wanted ? (
          <EmptyState kind="no-results" title="No secret has that name" />
        ) : (
          <EmptyState title="No secrets in this project">Add one in the console, or move a found key here.</EmptyState>
        ))}
      {groups.map(({ environment, secrets }) => (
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
      ))}
    </>
  );
}

export function Page() {
  const id = useId();
  const { data, error } = useRead(readReach, ["access"]);
  const [picked, setPicked] = useState("");
  const [search, setSearch] = useState("");
  if (!data) return error ? <Failed error={error} /> : <Loader />;
  const { projects, secrets } = data;
  // Opens on a project that has something to show.
  const open =
    projects.find((p) => p.id === picked) ??
    projects.find((p) => secrets.some((s) => s.project_id === p.id)) ??
    projects[0];
  return (
    <>
      {error && <Failed error={error} />}
      {open ? (
        <>
          <div className="mb-5 flex items-center gap-3">
            <Select value={open.id} onValueChange={setPicked}>
              <SelectTrigger aria-label="Project" className="min-w-44">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {projects.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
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
          <Environments key={open.id} project={open.id} reach={data} search={search} />
        </>
      ) : (
        <EmptyState title="No secrets yet">The secrets your agents may use show here, by name.</EmptyState>
      )}
    </>
  );
}
