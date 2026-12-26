// Access pages inside one Secret Management project: machine identities and approvals.
// The per-project stores are in access-store.ts. On a control plane, they are its workload identities.
import { setting } from "../runtimeSettings";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Badge } from "@locksmith-hq/ui/badge";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Card } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../Dropdown";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useState } from "react";
import { Empty, Head, Icon, ago, warn, type PageProps, type Pages } from "../kit";
import { live } from "../data";
import { agentNames, write } from "../live";
import { toMachine, useAccess, type Kind } from "./access-store";
import { FormSteps } from "../FormSteps";
import { Modal, ModalDescription, ModalTitle } from "../Modal";
import "./access.css";

const pid = (project?: string) => project ?? "acme-api";
const HOW: Record<Kind, string> = {
  "GitHub Actions": "Short-lived identity from GitHub; nothing stored",
  Kubernetes: "Short-lived identity from the cluster; nothing stored",
  "Agent platform": "Short-lived grant signed by the agent's platform; nothing stored",
  Token: "Long-lived token that can leak (weakest)",
};

/** The audience a workload identity expects by default: the control plane's own address, as the GitHub action asks. */
const defaultAudience = (api = setting("VITE_API_URL") ?? "/", here = location.href) =>
  new URL(api, here).href.replace(/\/$/, "");

// ---------------------------------------------------------------- Machine identities
// CI jobs and workloads that are not AI agents, and the environments each may read.
function Machines({ project, say }: PageProps) {
  const id = pid(project),
    a = useAccess(id);
  const [adding, setAdding] = useState(false);
  const [kind, setKind] = useState<Kind>("GitHub Actions");
  const [once, setOnce] = useState<string | null>(null);
  const [ask, setAsk] = useState<string | null>(null);
  const create = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget),
      name = String(f.get("name"))
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9-]/g, "-");
    const envs = f.getAll("env").map(String),
      d = String(f.get("detail") ?? "").trim();
    if (a.machines.some((m) => m.name === name)) return say(`A machine identity called ${name} already exists`);
    if (live.on) return createLive(f, name, d);
    if (envs.length === 0) return say("Pick at least one environment");
    const cond: [string, string][] =
      kind === "Token"
        ? []
        : kind === "GitHub Actions"
          ? [
              ["Repository", d],
              ["Branch", String(f.get("branch") ?? "").trim() || "main"],
            ]
          : [["Service account", d]];
    a.addMachine({ name, kind, cond, envs, last: null, tail: kind === "Token" ? "new1" : "" });
    setOnce(kind === "Token" ? name : null);
    setAdding(false);
    say(`Added machine identity ${name}`);
  };
  // On a control plane a machine identity signs in as an agent, and reads what that agent's grants allow here.
  const createLive = (f: FormData, name: string, d: string) => {
    const agent = String(f.get("agent") ?? ""),
      audience = String(f.get("audience") ?? "").trim(),
      branch = String(f.get("branch") ?? "").trim();
    if (!agent) return say("Create an agent first: a machine identity signs in as one");
    const [namespace, serviceaccount] = d.split("/");
    if (kind === "Kubernetes" && !(namespace && serviceaccount))
      return warn("Write the service account as namespace/name");
    write(
      (r) =>
        r.addMachine(
          kind === "GitHub Actions"
            ? { preset: "github", name, agent, audience, repository: d, ref: `refs/heads/${branch || "main"}` }
            : {
                preset: "kubernetes",
                name,
                agent,
                audience,
                issuer: String(f.get("issuer") ?? ""),
                namespace,
                serviceaccount,
              },
        ),
      (made) => {
        if (made) a.addMachine(toMachine(made, id));
        setAdding(false);
        say(`Added machine identity ${name}`);
      },
      warn,
    );
  };
  const revoke = (name: string) =>
    write(
      (r) => r.revokeMachine(name),
      () => {
        a.revokeMachine(name);
        setAsk(null);
        say(`Revoked ${name}`);
      },
      warn,
    );
  return (
    <section>
      <Head title="Machine identities">
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add machine identity
        </Button>
      </Head>
      {!live.on && (
        <Alert variant="warning" role="note" className="mb-4">
          <Icon name="alert" />
          <AlertDescription>
            Unlike an agent, a machine identity does receive secret values. That is why it is listed apart from agents.
            Give each one the fewest environments it needs.
          </AlertDescription>
        </Alert>
      )}
      {adding && (
        <Modal onClose={() => setAdding(false)}>
          <FormSteps
            label="Add machine identity"
            header={
              <>
                {" "}
                <ModalTitle>Add a machine identity</ModalTitle>
                <ModalDescription>
                  {live.on
                    ? "No secret is stored for this machine identity. It proves who it is each time it asks, and gets a short-lived token for the agent it signs in as."
                    : kind === "Token"
                      ? "A token is the weakest choice: anyone who copies it can read these environments until you revoke it. Use GitHub Actions or Kubernetes when you can."
                      : "No secret is stored for this machine identity. It proves who it is each time it asks."}
                </ModalDescription>
              </>
            }
            submit="Add machine identity"
            onSubmit={create}
            steps={[
              {
                name: "Details",
                body: (
                  <>
                    <Field>
                      <FieldLabel required htmlFor="machine-name">
                        Name
                      </FieldLabel>
                      <Input
                        id="machine-name"
                        name="name"
                        required
                        autoFocus
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="release-job"
                      />
                    </Field>
                    <Field>
                      <FieldLabel required>Proves who it is with</FieldLabel>
                      <Dropdown
                        aria-required
                        value={kind}
                        onChange={(e) => setKind(e as Kind)}
                        aria-label="Proves who it is with"
                      >
                        <Option>GitHub Actions</Option>
                        <Option>Kubernetes</Option>
                        {!live.on && <Option>Token</Option>}
                      </Dropdown>
                    </Field>
                    {live.on && (
                      <Field>
                        <FieldLabel required>Signs in as</FieldLabel>
                        <Dropdown aria-required name="agent" aria-label="Signs in as">
                          {agentNames().map((g) => (
                            <Option key={g}>{g}</Option>
                          ))}
                        </Dropdown>
                      </Field>
                    )}
                  </>
                ),
              },
              {
                name: kind === "Token" ? "Access" : "Identity",
                body: (
                  <>
                    {" "}
                    {live.on && kind === "Kubernetes" && (
                      <Field>
                        <FieldLabel required htmlFor="machine-issuer">
                          Cluster issuer
                        </FieldLabel>
                        <Input
                          id="machine-issuer"
                          name="issuer"
                          type="url"
                          required
                          autoComplete="off"
                          placeholder="https://oidc.example.com"
                        />
                      </Field>
                    )}
                    {kind !== "Token" && (
                      <Field>
                        <FieldLabel required htmlFor="machine-detail">
                          {kind === "Kubernetes" ? "Service account" : "Repository"}
                        </FieldLabel>
                        <Input
                          id="machine-detail"
                          key={kind}
                          name="detail"
                          required
                          autoComplete="off"
                          placeholder={kind === "Kubernetes" ? "prod/release" : `acme/${id}`}
                        />
                      </Field>
                    )}
                    {kind === "GitHub Actions" && (
                      <Field>
                        <FieldLabel htmlFor="machine-branch">Branch</FieldLabel>
                        <Input id="machine-branch" name="branch" autoComplete="off" placeholder="main" />
                      </Field>
                    )}
                    {live.on && (
                      <Field>
                        <FieldLabel required htmlFor="machine-audience">
                          Audience
                        </FieldLabel>
                        <Input
                          id="machine-audience"
                          name="audience"
                          required
                          autoComplete="off"
                          defaultValue={defaultAudience()}
                        />
                      </Field>
                    )}
                    {!live.on && (
                      <fieldset className="ac-fs">
                        <legend className="ac-leg text-[13px] leading-5 font-semibold text-foreground">May read</legend>
                        <div className="flex flex-wrap items-center gap-4">
                          {a.envs.map((e) => (
                            <label key={e} className="flex items-center ac-chk">
                              <Checkbox name="env" value={e} defaultChecked={e !== a.prod} />
                              {e}
                            </label>
                          ))}
                        </div>
                      </fieldset>
                    )}
                  </>
                ),
              },
            ]}
          />
        </Modal>
      )}
      {once && (
        <Card variant="panel" className="panel once block" role="status">
          <h2>Copy the token for {once} now</h2>
          <p>It is shown once and cannot be retrieved again. Store it only in the machine's own secret store.</p>
          <code className="block" data-sentry-block>
            lsm_sample_not_real
          </code>
          <Button variant="outline" size="sm" className="ac-top" type="button" onClick={() => setOnce(null)}>
            I have copied it
          </Button>
        </Card>
      )}
      {a.machines.length === 0 ? (
        <Empty icon="run">
          <b>No machine identities yet.</b> Add a CI job or workload that needs to read secrets from {id}.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Machine identity</TableHead>
                <TableHead>Proves who it is with</TableHead>
                <TableHead>May read</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {a.machines.map((m) => (
                <TableRow key={m.name}>
                  <TableCell className="strong">{m.name}</TableCell>
                  <TableCell>
                    {m.kind}
                    {m.kind === "Token" && (
                      <Badge variant="outline" className="ml-1.5 text-(--warning-text)">
                        Weakest
                      </Badge>
                    )}
                    <br />
                    <span className="text-muted-foreground small">
                      {m.cond.map(([k, v]) => `${k} ${v}`).join(", ") || `Token ending ${m.tail}`}. {HOW[m.kind]}.
                      {m.agent && ` Signs in as ${m.agent}.`}
                    </span>
                  </TableCell>
                  <TableCell className={m.envs.length ? "mono" : "text-muted-foreground"}>
                    {m.envs.join(", ") || "Nothing here yet"}
                  </TableCell>
                  <TableCell className={m.last === null ? "text-muted-foreground" : undefined}>
                    {m.last === null ? "Not yet" : ago(m.last)}
                  </TableCell>
                  <TableCell className="num nowrap">
                    <RowActions
                      name={m.name}
                      actions={[{ label: "Revoke", run: () => setAsk(m.name), danger: true }]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <ConfirmDialog
        danger
        open={ask !== null}
        onClose={() => setAsk(null)}
        onConfirm={() => (ask ? revoke(ask) : undefined)}
        title={ask ? `Revoke ${ask}?` : ""}
        confirmLabel="Revoke"
      >
        Its next request fails. Add the machine identity again to give it access back.
      </ConfirmDialog>
    </section>
  );
}

export const pages: Pages = { "secrets/machines": Machines };
