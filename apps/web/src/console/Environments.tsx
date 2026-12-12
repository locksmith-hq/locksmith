// The workspace's environments page: the default environments every new project starts with (a
// project copies the list when it is made, and later changes leave existing projects alone). Each environment name
// has a page that shows which projects have one by that name.
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Card } from "@locksmith-hq/ui/card";
import { useState } from "react";
import { toast } from "sonner";
import * as seed from "./data";
import { EnvEditor } from "./EnvEditor";
import { write } from "./live";
import { Crumbs, Head, plural, warn } from "./kit";

export function Environments({ env, secrets }: { env?: string; secrets: seed.Secret[] }) {
  return env ? <EnvironmentPage env={decodeURIComponent(env)} secrets={secrets} /> : <EnvironmentList />;
}

function EnvironmentList() {
  const [envs, setEnvsNow] = useState(seed.defaults.envs);
  // The list is saved as a whole on every change; the page shows the change once the API took it.
  const save = (next: seed.DefaultEnv[]) =>
    write(
      (r) => r.setDefaultEnvs(next),
      () => {
        seed.defaults.envs = next;
        setEnvsNow(next);
        toast.success("Default environments saved", { description: "New projects start with this list." });
      },
      warn,
    );
  return (
    <section>
      <Head
        title="Environments"
        sub="The environments new projects in this workspace start with. Each project then has its own and can change them."
      />
      <EnvEditor envs={envs} save={save} href={(e) => `#/environments/${encodeURIComponent(e)}`} />
    </section>
  );
}

/** One environment name: which projects have an environment by that name, and whether each tags it production. */
function EnvironmentPage({ env, secrets }: { env: string; secrets: seed.Secret[] }) {
  const using = seed.projects.filter((p) => p.envs.includes(env));
  const isDefault = seed.defaults.envs.find((e) => e.name === env);
  if (!isDefault && using.length === 0)
    return (
      <EmptyState
        kind="no-results"
        title={`There is no environment named ${env}`}
        action={
          <Button asChild variant="outline">
            <a href="#/environments">Back to environments</a>
          </Button>
        }
      />
    );
  return (
    <section>
      <Crumbs trail={[["Environments", "#/environments"], [env]]} />
      <Head
        title={env}
        sub={`${plural(using.length, "project")} ${using.length === 1 ? "has" : "have"} an environment by this name.${
          isDefault ? " New projects start with it." : ""
        }`}
      >
        {isDefault?.production && <Badge className="tag-prod">Production</Badge>}
      </Head>
      <Card variant="panel" className="panel">
        <h2>Projects</h2>
        <ul className="plain">
          {using.map((p) => (
            <li key={p.id}>
              <a className="ls-link" href={`#/secrets/${part(p.id)}/secrets/${part(env)}`}>
                {p.id}
              </a>
              <span className="muted">
                {plural(secrets.filter((s) => s.project === p.id && s.env === env).length, "secret")}
                {p.prod.includes(env) ? " · production" : ""}
              </span>
            </li>
          ))}
          {using.length === 0 && <li className="muted">No project has this environment.</li>}
        </ul>
      </Card>
    </section>
  );
}
