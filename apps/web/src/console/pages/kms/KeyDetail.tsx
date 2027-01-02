// One sample key.
import { days, useKms, viewOf } from "./store";
import { useState } from "react";
import { NotFound, Sel } from "./parts";
import { OLD_VERSION, ROTATED, VERSION_WORDS, opLabel, specInfo, specOps, type Op } from "../kms-live-data";
import { clientHref, rotationOf } from "../kms-view";
import { Crumbs, DAY, Empty, Head, Icon, NOW, Switch, ago, inTime, plural } from "../../kit";
import { AccessGrid, HazardPanel, LogView, StatusPill, UsageChart, type GridRow } from "../kms-parts";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { Card } from "@locksmith-hq/ui/card";
import { Facts } from "@locksmith-hq/ui/facts";
import { ROTATIONS } from "./sample";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Timeline, TimelineItem } from "@locksmith-hq/ui/timeline";

/** One key, in tabs: an overview (facts, use, rotation, turning off and deletion), its versions, who may use it, its log. */
export function KeyDetail({ name, say }: { name: string; say: (n: string) => void }) {
  const kms = useKms(say);
  const [asking, setAsking] = useState(false);
  const [tab, setTab] = useState("overview");
  const k = kms.keyBy(name);
  const back = "#/app/keys/keys";
  if (!k) return <NotFound what="key" list="Keys" href={back} name={name} />;
  const kv = viewOf(k);
  const cur = k.versions[0]!;
  const ops = specOps(k.spec);
  const info = specInfo(k.spec);
  const late = rotationOf(kv, NOW) === "overdue";
  const users = kms.clients.filter((c) => c.perms[k.name]?.length).length;
  const mine = kms.rows.filter((r) => r.keyId === k.name);
  const grid: GridRow[] = kms.clients.map((c) => ({
    id: c.name,
    label: (
      <>
        <a className="mono" href={clientHref(c.name)}>
          {c.name}
        </a>{" "}
        <Badge variant="secondary">{c.kind}</Badge>
      </>
    ),
    search: `${c.name} ${c.kind}`,
    supports: ops,
    granted: c.perms[k.name] ?? [],
    aria: (o) => `${c.name} may ${opLabel(o).toLowerCase()} with ${k.name}`,
  }));
  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Keys", back], [k.name]]} />
        <Head title={k.name}>
          <Button type="button" disabled={!k.enabled || !!k.deleteAt} onClick={() => kms.rotate(k)}>
            <Icon name="rotate" />
            Rotate now
          </Button>
        </Head>
        {k.deleteAt && (
          <Alert role="status">
            <AlertDescription>
              This key is gone {inTime(k.deleteAt)}. Data it protects cannot be read after that.{" "}
              <Button variant="outline" size="sm" type="button" onClick={() => kms.cancelDelete(k)}>
                Cancel deletion
              </Button>
            </AlertDescription>
          </Alert>
        )}
      </div>

      <Tabs value={tab} onValueChange={setTab} className="kms-tabs">
        <TabsList variant="line" aria-label={`About ${k.name}`}>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="versions">
            Versions <span className="n">{k.versions.length}</span>
          </TabsTrigger>
          <TabsTrigger value="access">
            Access <span className="n">{users}</span>
          </TabsTrigger>
          <TabsTrigger value="activity">
            Activity <span className="n">{mine.length}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="kms-cols">
            <div>
              <Card variant="panel" className="panel block">
                <h2>Details</h2>
                <Facts
                  items={[
                    { label: "Status", value: <StatusPill status={kv.status} deleteAt={k.deleteAt} /> },
                    {
                      label: "Type",
                      value: info.name,
                    },
                    { label: "Key id", value: <span className="mono">{k.id}</span> },
                    { label: "Current version", value: <span className="mono">v{cur.n}</span> },
                    { label: "Last used", value: ago(kms.keyUsed(k)) },
                    { label: "Clients", value: users ? plural(users, "client") : "None yet" },
                  ]}
                />
              </Card>
              <Card variant="panel" className="panel block">
                <UsageChart rows={kms.rows} now={NOW} keyId={k.name} />
              </Card>
            </div>
            <div>
              <Card variant="panel" className="panel block">
                <h2>Rotation</h2>
                <Facts
                  className="kms-rot"
                  items={[
                    {
                      label: "Schedule",
                      value: (
                        <Sel
                          label="Rotation schedule"
                          value={String(k.every ?? 0)}
                          onChange={(x) => kms.setEvery(k, Number(x) || null)}
                          options={ROTATIONS.map(([n, t]) => [String(n), t])}
                        />
                      ),
                    },
                    { label: "Last rotated", value: ago(cur.created) },
                    {
                      label: "Next rotation",
                      value:
                        kv.due === null ? (
                          "Manual only"
                        ) : late ? (
                          <span className="kms-warn">Overdue by {days(Math.floor((NOW - kv.due) / DAY))}</span>
                        ) : (
                          inTime(kv.due)
                        ),
                    },
                  ]}
                />
                <p className="kms-sub m-0">Rotating adds a new version. {ROTATED[info.usage]}</p>
              </Card>
              <HazardPanel title="Turn off or delete">
                <SettingRow
                  title="Enabled"
                  about={
                    k.deleteAt
                      ? "Turning it on also cancels the scheduled deletion."
                      : "When off, every request for this key is denied. Nothing is lost."
                  }
                >
                  <Switch
                    label={`Enable ${k.name}`}
                    checked={k.enabled && !k.deleteAt}
                    onChange={(on) => kms.setEnabled(k, on)}
                  />
                </SettingRow>
                <SettingRow
                  title="Deletion"
                  about={
                    k.deleteAt
                      ? `Scheduled ${inTime(k.deleteAt)}. You can still cancel.`
                      : `Waits ${days(kms.cfg.wait)} (set in Settings). The key is disabled meanwhile and you can cancel.`
                  }
                >
                  {k.deleteAt ? (
                    <Button variant="outline" size="sm" type="button" onClick={() => kms.cancelDelete(k)}>
                      Cancel deletion
                    </Button>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      onClick={() => setAsking(true)}
                    >
                      Schedule deletion
                    </Button>
                  )}
                </SettingRow>
              </HazardPanel>
              <ConfirmDialog
                danger
                open={asking}
                onClose={() => setAsking(false)}
                onConfirm={() => kms.scheduleDelete(k)}
                title={`Schedule ${k.name} for deletion?`}
                confirmLabel="Schedule deletion"
              >
                The key is disabled now and deleted in {days(kms.cfg.wait)}. Until then you can cancel. After that, data
                it protects cannot be read.
              </ConfirmDialog>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="versions">
          <Card variant="panel" className="panel block">
            <h2>Versions</h2>
            <p className="text-muted-foreground">{VERSION_WORDS[info.usage].intro}.</p>
            <Timeline newestFirst aria-label="Versions">
              {k.versions.map((x, i) => (
                <TimelineItem
                  key={x.n}
                  title={<span className="mono">v{x.n}</span>}
                  when={`created ${ago(x.created)}`}
                  {...(i === 0 ? { tone: "live" as const } : {})}
                >
                  {i === 0 ? VERSION_WORDS[info.usage].current : OLD_VERSION[info.usage]}
                </TimelineItem>
              ))}
            </Timeline>
          </Card>
        </TabsContent>

        <TabsContent value="access">
          <Card variant="panel" className="panel block">
            <h2>Clients that may use it</h2>
            <p className="text-muted-foreground">
              Tick what each client may do. This is the same setting as on the Clients page.
            </p>
            {kms.clients.length === 0 ? (
              <Empty icon="s_terminal">
                No clients yet. <a href="#/app/keys/clients">Add a client</a> first.
              </Empty>
            ) : (
              <AccessGrid
                rows={grid}
                cols={ops}
                head="Client"
                caption={`Clients and what each may do with ${k.name}`}
                noun="client"
                onToggle={(r, o, on) => kms.setPerm(r.id, k.name, o as Op, on)}
              />
            )}
          </Card>
        </TabsContent>

        <TabsContent value="activity">
          <LogView
            rows={kms.rows}
            now={NOW}
            links={kms.links}
            keyId={k.name}
            empty={<Empty icon="doc">No activity on this key yet.</Empty>}
          />
        </TabsContent>
      </Tabs>
    </section>
  );
}
