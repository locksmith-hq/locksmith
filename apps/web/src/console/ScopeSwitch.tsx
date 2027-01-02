// The project in the header that every product reads.
import * as seed from "./data";
import { useScope } from "./scope";
import { useState } from "react";
import { Icon } from "./kit";
import { PictureTile } from "./WorkspaceIcon";
import { plural } from "./time";
import { Check, Chevrons, Selector } from "./Selector";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";

/**
 * The project scope, next to the workspace switcher: "All projects" or one project the viewer can open. Someone in
 * exactly one project gets no choice (`all` false and one project): the switcher just names it.
 */
export function ScopeSwitch({
  shown,
  projects,
  all,
  canCreate,
}: {
  /** The scope the switcher shows: the all-projects pages show "all" whatever project is in scope. */
  shown: string;
  projects: seed.Project[];
  all: boolean;
  /** Workspace admins create projects; the switcher offers it like the workspace menu offers a new workspace. */
  canCreate: boolean;
}) {
  const { pick } = useScope();
  const scope = shown;
  const [q, setQ] = useState("");
  const found = projects.filter((x) => x.id.includes(q.trim().toLowerCase()));
  const label = scope === "all" ? "All projects" : scope;
  const face = (
    <>
      {scope === "all" ? (
        <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
          <Icon name="grid" />
        </span>
      ) : (
        <PictureTile scope name={scope} src={projects.find((x) => x.id === scope)?.avatar} />
      )}
      <span>
        {label}
        <small>{scope === "all" ? `${plural(projects.length, "project")}` : "Project"}</small>
      </span>
    </>
  );
  if (!all && projects.length <= 1 && !canCreate)
    return (
      // Laid out like the switcher's button (`.org`: the name over its small label), without the chevron or menu.
      <span className="org scope inline-flex items-center gap-2 px-2.5" title="Your project">
        {face}
      </span>
    );
  return (
    <Selector
      title="Switch project"
      summary={
        <>
          {face}
          <Chevrons />
        </>
      }
    >
      {(shut) => {
        const choose = (s: string) => {
          shut();
          setQ("");
          pick(s);
        };
        return (
          <>
            {all && (
              <Button
                variant="ghost"
                type="button"
                aria-current={scope === "all" || undefined}
                onClick={() => choose("all")}
              >
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="grid" />
                </span>
                All projects
                {scope === "all" && <Check />}
              </Button>
            )}
            {projects.length > 6 && (
              <Input
                type="search"
                aria-label="Find a project"
                placeholder="Find a project"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            )}
            {found.map((x) => (
              <Button
                variant="ghost"
                type="button"
                key={x.id}
                aria-current={x.id === scope || undefined}
                onClick={() => choose(x.id)}
              >
                <PictureTile scope name={x.id} src={x.avatar} />
                {x.id}
                {x.id === scope && <Check />}
              </Button>
            ))}
            {found.length === 0 && q && <p className="text-muted-foreground small">No project matches “{q}”.</p>}
            {projects.length === 0 && <p className="text-muted-foreground small">No projects yet.</p>}
            {canCreate && (
              <a href="#/projects/new" onClick={shut}>
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="plus" />
                </span>
                New project
              </a>
            )}
          </>
        );
      }}
    </Selector>
  );
}
