// Secret Management lobby: what needs attention across projects, and how each project stands.
// Secrets and grants come from the same store as the Agent Gateway Grants page, so a fix here shows there. Connected,
// that store holds the workspace's own secrets, and each fix goes through the API first.
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";
import { Bar, BarChart, CartesianGrid, Cell, XAxis, YAxis } from "recharts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useState } from "react";
import {
  Empty,
  Head,
  Icon,
  SectionHead,
  NOW,
  DAY,
  ago,
  plural,
  projects,
  warn,
  type PageProps,
  type Pages,
} from "../kit";
import { send, write } from "../live";
import { useSecrets, type Secret } from "./gateway-data";
import { counted } from "../data";
import "./lobby.css";
import { SecretUsages } from "../secret-usages";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";

type Kind = "stale" | "noexpiry" | "unused";
const KINDS: Record<Kind, { label: string; why: (s: Secret) => string }> = {
  stale: { label: "Not updated in 90 days", why: (s) => `Last changed ${ago(s.updated)}. Add a new version.` },
  noexpiry: {
    label: "Grant with no expiry",
    why: (s) =>
      `${s.grants
        .filter((g) => g.expires === null)
        .map((g) => g.agent)
        .join(", ")} can use it until someone revokes it.`,
  },
  unused: {
    label: "Never used",
    why: (s) =>
      s.grants.length > 0
        ? `No agent has used it, yet ${plural(s.grants.length, "agent")} can. Remove the grants or delete it.`
        : "No agent or sync has read it. Delete it if you no longer need it.",
  },
};
const attentionOf = (ss: Secret[]) =>
  ss.flatMap((s) => {
    const out: { id: string; kind: Kind; s: Secret }[] = [];
    const add = (kind: Kind) => out.push({ id: `${s.id}-${kind}`, kind, s });
    // A cloud role has no value to renew.
    if (!s.cloudRole && NOW - s.updated >= 90 * DAY) add("stale");
    if (s.grants.some((g) => g.expires === null)) add("noexpiry");
    // A secret made this month is new, not unused.
    if (s.lastUsed === null && NOW - s.updated >= 30 * DAY) add("unused");
    return out;
  });

// The overview's charts read the same secrets as the list beside them, so a fix there moves a bar here.
const AGES = [
  { bucket: "< 7 days", max: 7 },
  { bucket: "7–30 days", max: 30 },
  { bucket: "30–90 days", max: 90 },
  { bucket: "90+ days", max: Infinity },
] as const;
const ageRows = (ss: Secret[]) =>
  AGES.map((a, i) => ({
    bucket: a.bucket,
    count: ss.filter((s) => {
      const days = (NOW - s.updated) / DAY;
      return days < a.max && (i === 0 || days >= AGES[i - 1]!.max);
    }).length,
  }));
const ageConfig: ChartConfig = { count: { label: "Secrets", color: "var(--chart-1)" } };
const grantConfig: ChartConfig = {
  expiring: { label: "Expires", color: "var(--chart-1)" },
  open: { label: "No expiry", color: "var(--warning)" },
};
const axis = { tickLine: false, axisLine: false, fontSize: 12 } as const;
/** Rows shown before "Show all": enough to act on without pushing the charts and projects out of sight. */
const FIRST = 6;

// Secret Management overview: what to fix first across every project, beside the evidence, then a line per project.
function Overview({ say }: PageProps) {
  const [secs, setSecs] = useSecrets();
  const [confirm, setConfirm] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const open = attentionOf(counted(secs));
  const shown = all ? open : open.slice(0, FIRST);
  const ages = ageRows(counted(secs).filter((s) => !s.cloudRole));
  const grants = projects.map((p) => {
    const gs = counted(secs)
      .filter((s) => s.project === p.id)
      .flatMap((s) => s.grants);
    return {
      project: p.id,
      expiring: gs.filter((g) => g.expires !== null).length,
      open: gs.filter((g) => g.expires === null).length,
    };
  });
  const anyGrant = grants.some((g) => g.expiring + g.open > 0);
  const doomed = open.find((a) => a.id === confirm);
  const edit = (id: string, f: (s: Secret) => Secret) => setSecs((ss) => ss.map((s) => (s.id === id ? f(s) : s)));
  const rows = projects.map((p) => {
    const ss = counted(secs).filter((s) => s.project === p.id);
    return {
      p,
      n: ss.length,
      agents: new Set(ss.flatMap((s) => s.grants.map((g) => g.agent))).size,
      last: ss.length ? Math.max(...ss.map((s) => s.updated)) : null,
    };
  });

  // The fix beside an item. Each one changes the shared secrets, so Grants and the projects table agree at once.
  const fix = (a: (typeof open)[number]) => {
    const { s } = a;
    const where = `${s.name} in ${s.project}/${s.env}`;
    if (a.kind === "noexpiry")
      return (
        <Button
          variant="outline"
          size="sm"
          type="button"
          aria-label={`Set expiry to 7 days for ${where}`}
          onClick={() =>
            write(
              (r) =>
                Promise.all(
                  s.grants.filter((g) => g.expires === null).map((g) => r.regrant(s.id, g.agent, NOW + 7 * DAY)),
                ),
              () => {
                edit(s.id, (x) => ({
                  ...x,
                  grants: x.grants.map((g) => (g.expires === null ? { ...g, expires: NOW + 7 * DAY } : g)),
                }));
                say(`Grants on ${s.name} now expire in 7 days`);
              },
              warn,
            )
          }
        >
          Set expiry to 7 days
        </Button>
      );
    if (a.kind === "unused" && s.grants.length > 0)
      return (
        <Button
          variant="outline"
          size="sm"
          type="button"
          aria-label={`Remove unused grants for ${where}`}
          onClick={async () => {
            // Each grant the API refused stays on screen, so a second press retries only those.
            const done = await Promise.allSettled(s.grants.map((g) => send((r) => r.revoke(s.id, g.agent))));
            const gone = new Set(s.grants.filter((_, i) => done[i]!.status === "fulfilled").map((g) => g.agent));
            edit(s.id, (x) => ({ ...x, grants: x.grants.filter((g) => !gone.has(g.agent)) }));
            if (gone.size) say(`Removed ${plural(gone.size, "grant")} from ${s.name}`);
            if (gone.size < s.grants.length)
              warn(`${plural(s.grants.length - gone.size, "grant")} could not be removed`);
          }}
        >
          Remove unused {s.grants.length === 1 ? "grant" : "grants"}
        </Button>
      );
    if (a.kind === "unused")
      return (
        <Button
          variant="outline"
          size="sm"
          type="button"
          aria-label={`Delete ${where}`}
          onClick={() => setConfirm(a.id)}
        >
          Delete secret
        </Button>
      );
    return null;
  };

  return (
    <section>
      <Head title="Overview" />
      <div className="lb-grid">
        <Card variant="panel" className="panel block" role="region" aria-labelledby="lb-need">
          <div className="lb-card-head">
            <h2 id="lb-need" className="lb-card-h">
              Needs attention
            </h2>
            <span className="text-muted-foreground small">{plural(open.length, "item")}</span>
          </div>
          {open.length === 0 ? (
            <Empty icon="shield">
              <b>Nothing needs attention.</b> New items appear here as secrets age or are shared.
            </Empty>
          ) : (
            <>
              <ul className="lb-need">
                {shown.map((a) => (
                  <li key={a.id}>
                    <span className="lb-mark" aria-hidden="true">
                      <Icon name={a.kind === "unused" ? "search" : a.kind === "stale" ? "clock" : "alert"} />
                    </span>
                    <div className="min-w-0">
                      <a href={`#/secrets/${a.s.project}`} className="font-medium mono lb-name">
                        {a.s.name}
                      </a>{" "}
                      <span className="text-muted-foreground small">
                        {a.s.project} / {a.s.env}
                      </span>
                      <p>
                        <span className="text-(--warning-text)">{KINDS[a.kind].label}.</span> {KINDS[a.kind].why(a.s)}
                      </p>
                    </div>
                    <span className="lb-fix">{fix(a)}</span>
                  </li>
                ))}
              </ul>
              {open.length > FIRST && (
                <Button variant="link" size="sm" type="button" className="lb-more" onClick={() => setAll((x) => !x)}>
                  {all ? "Show fewer" : `Show all ${open.length}`}
                </Button>
              )}
            </>
          )}
        </Card>
        <div className="lb-side">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="lb-age">
            <h2 id="lb-age" className="lb-card-h">
              Time since last change
            </h2>
            <p className="text-muted-foreground small lb-card-sub">
              Secrets, by how long ago they last got a new version.
            </p>
            <ChartContainer config={ageConfig} className="lb-chart w-full">
              <BarChart data={ages} margin={{ left: 0, right: 8, top: 8 }}>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="bucket" {...axis} interval={0} />
                <YAxis allowDecimals={false} width={28} {...axis} />
                <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
                <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} maxBarSize={44}>
                  {/* Over 90 days is what Needs attention lists as not updated: the same amber. */}
                  {ages.map((r, i) => (
                    <Cell key={r.bucket} fill={i === AGES.length - 1 ? "var(--warning)" : "var(--color-count)"} />
                  ))}
                </Bar>
              </BarChart>
            </ChartContainer>
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-labelledby="lb-grants">
            <div className="lb-card-head">
              <h2 id="lb-grants" className="lb-card-h">
                Agent access by project
              </h2>
              <span className="lb-legend" aria-hidden="true">
                <span>
                  <i />
                  Expires
                </span>
                <span>
                  <i data-k="open" />
                  No expiry
                </span>
              </span>
            </div>
            <p className="text-muted-foreground small lb-card-sub">Grants on each project's secrets.</p>
            {anyGrant ? (
              <ChartContainer
                config={grantConfig}
                className="w-full"
                style={{ height: Math.max(120, grants.length * 36 + 28) }}
              >
                <BarChart data={grants} layout="vertical" margin={{ left: 0, right: 12 }}>
                  <CartesianGrid horizontal={false} />
                  <XAxis type="number" allowDecimals={false} {...axis} />
                  <YAxis type="category" dataKey="project" width={84} {...axis} />
                  <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
                  <Bar dataKey="expiring" stackId="g" fill="var(--color-expiring)" maxBarSize={20} />
                  <Bar dataKey="open" stackId="g" fill="var(--color-open)" radius={[0, 4, 4, 0]} maxBarSize={20} />
                </BarChart>
              </ChartContainer>
            ) : (
              <p className="text-muted-foreground small m-0">No agent has access to a secret yet.</p>
            )}
          </Card>
        </div>
      </div>
      {doomed && (
        <Modal onClose={() => setConfirm(null)}>
          <ModalHeader icon={<Icon name="alert" />} iconTone="danger">
            <ModalTitle>Delete {doomed.s.name}?</ModalTitle>
            <ModalDescription>
              From {doomed.s.project}/{doomed.s.env}. Its versions go with it and this cannot be undone.
            </ModalDescription>
          </ModalHeader>
          <ModalBody>
            <SecretUsages project={doomed.s.project} env={doomed.s.env} secretId={doomed.s.id} />
          </ModalBody>
          <ModalFooter>
            <Button variant="ghost" type="button" onClick={() => setConfirm(null)}>
              Keep it
            </Button>
            <Button
              variant="destructive"
              type="button"
              onClick={() =>
                write(
                  (r) => r.deleteSecret(doomed.s.project, doomed.s.env, doomed.s.id),
                  () => {
                    setSecs((ss) => ss.filter((x) => x.id !== doomed.s.id));
                    setConfirm(null);
                    say(`Deleted ${doomed.s.name}`);
                  },
                  warn,
                )
              }
            >
              Delete secret
            </Button>
          </ModalFooter>
        </Modal>
      )}
      <SectionHead top={28}>
        <h2>Projects</h2>
        <span className="n">{projects.length}</span>
      </SectionHead>
      <div className="table-wrap">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Project</TableHead>
              <TableHead>Environments</TableHead>
              <TableHead className="num">Secrets</TableHead>
              <TableHead className="num">Agents with access</TableHead>
              <TableHead>Last change</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map(({ p, n, agents, last }) => (
              <TableRow key={p.id}>
                <TableCell>
                  <a href={`#/secrets/${p.id}`} className="font-medium">
                    {p.id}
                  </a>
                </TableCell>
                <TableCell className="text-muted-foreground">{p.envs.join(", ")}</TableCell>
                <TableCell className="num mono">{n}</TableCell>
                <TableCell className="num mono">{agents}</TableCell>
                <TableCell className="text-muted-foreground">{last === null ? "No secrets" : ago(last)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </section>
  );
}

export const pages: Pages = { "secrets-lobby/overview": Overview };
