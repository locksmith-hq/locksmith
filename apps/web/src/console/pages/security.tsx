// Security product: findings, sources, rules and settings. Sample data only; nothing is scanned or saved.
// All four pages (and the finding view in securityDetail.tsx) read one shared store in securityStore.ts.
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Card } from "@locksmith-hq/ui/card";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Dropdown, Option } from "../../Dropdown";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Fragment, useState } from "react";
import { Empty, Head, Icon, Switch, ago, plural, type Pages, type PageProps } from "../kit";
import { FindingView, Path } from "./securityDetail";
import {
  href,
  ignored,
  offReason,
  openCount,
  rank,
  reconcile,
  scan,
  sevLabel,
  unid,
  useWorld,
  type Group,
  type Settings,
  type Status,
} from "./securityStore";
import { isoUtc, timeTitle } from "../time";
import "../settings.css";
import "./security.css";

/* ---------- Findings ---------- */
const STATUSES: (Status | "All")[] = ["All", "Open", "Resolved", "Not a secret"];

const SEVS = ["Critical", "High", "Low"];
const SRCS = ["Repository", "CI log", "Agent transcript"];

// What was found, where, and what to do about it. Open a finding to rotate, resolve or dismiss it.
function FindingList() {
  const [w] = useWorld();
  const [status, setStatus] = useState<Status | "All">("All");
  const [q, setQ] = useState("");
  const [picks, setPicks] = useState<FilterValue>({});
  const rows = w.findings;
  const open = rows.filter((f) => f.status === "Open");
  const crit = open.filter((f) => f.sev === "Critical").length;
  const needle = q.trim().toLowerCase();
  const shown = rows
    .filter((f) => status === "All" || f.status === status)
    .filter((f) => !picks.sev?.length || picks.sev.includes(f.sev))
    .filter((f) => !picks.src?.length || picks.src.includes(f.src))
    .filter(
      (f) =>
        !needle ||
        (f.secret ?? "").toLowerCase().includes(needle) ||
        f.spot.toLowerCase().includes(needle) ||
        f.srcName.toLowerCase().includes(needle) ||
        f.kind.toLowerCase().includes(needle),
    )
    .sort(
      (a, b) =>
        Number(b.status === "Open") - Number(a.status === "Open") || rank[a.sev] - rank[b.sev] || b.first - a.first,
    );
  const where = (f: (typeof rows)[number]) =>
    f.src === "Repository" ? f.srcName : f.src === "CI log" ? `CI log, ${f.srcName}` : `Transcript of ${f.srcName}`;

  return (
    <section>
      <Head title="Findings" />
      <p className="sec-status" role="status">
        {open.length === 0 ? "No open findings." : `${plural(open.length, "open finding")}, ${crit} critical.`}
      </p>
      <div className="sc-filters">
        <FilterBar
          filters={[
            { key: "sev", label: "Severity", options: SEVS },
            { key: "src", label: "Source", options: SRCS },
          ]}
          onChange={setPicks}
        >
          <InputGroup className="h-8 w-full sm:w-64">
            <InputGroupAddon>
              <Icon name="search" />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search findings"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Secret, file or source"
              autoComplete="off"
              spellCheck={false}
            />
          </InputGroup>
        </FilterBar>
        <ToggleGroup type="single" value={String(status)} aria-label="Status" className="sc-status">
          {STATUSES.map((s) => (
            <ToggleGroupItem key={s} size="sm" value={String(s)} onClick={() => setStatus(s)}>
              {s}
              {s !== "All" && <span className="n">{rows.filter((f) => f.status === s).length}</span>}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <Card variant="panel" className="panel block">
          <Empty icon={rows.length === 0 ? "shield" : "search"}>
            <b>{rows.length === 0 ? "Nothing found." : "No findings match."}</b>{" "}
            {rows.length === 0
              ? "Add a source and scan it."
              : "Change the search, the filters or the status to see the rest."}
          </Empty>
        </Card>
      ) : (
        <div className="table-wrap">
          <Table className="fnd">
            <TableHeader>
              <TableRow>
                <TableHead>Found</TableHead>
                <TableHead>Where</TableHead>
                <TableHead>First seen</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((f) => (
                <TableRow key={f.id}>
                  <TableCell>
                    <a className="strong" href={href("findings", f.id)}>
                      {f.kind}
                    </a>
                    {f.secret && (
                      <div className="text-muted-foreground small">
                        Matches{" "}
                        <span className="mono">
                          <Path p={f.secret} />
                        </span>
                      </div>
                    )}
                  </TableCell>
                  <TableCell>
                    {where(f)}
                    <div className="mono small text-muted-foreground">
                      <Path p={f.spot} />
                    </div>
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    <time dateTime={isoUtc(f.first)} title={timeTitle(f.first)}>
                      {ago(f.first)}
                    </time>
                  </TableCell>
                  <TableCell>
                    <span className="sev" data-sev={f.sev.toLowerCase()}>
                      {sevLabel(f)}
                    </span>
                  </TableCell>
                  <TableCell className={f.status === "Open" ? "st-open" : "st-done"}>
                    {f.status}
                    {f.status === "Open" && f.rotationOpened && <div className="small">Rotation opened</div>}
                    {f.reason && f.status === "Not a secret" && (
                      <div className="small text-muted-foreground">{f.reason}</div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}
function Findings(p: PageProps) {
  return p.sub ? <FindingView id={unid(p.sub)} say={p.say} /> : <FindingList />;
}

/* ---------- Sources ---------- */
const GROUPS: Group[] = ["Repositories", "CI logs", "Agent transcripts"];
const MORE_REPOS = ["acme/docs", "acme/mobile", "acme/data-tools"];

// What is being scanned, grouped by kind, with a switch and a scan button for each.
function Sources({ say }: PageProps) {
  const [w, setW] = useWorld();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<(typeof w.sources)[number] | null>(null);
  const rows = w.sources;
  const free = MORE_REPOS.filter((r) => !rows.some((s) => s.name === r));
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const repo = String(f.get("repo"));
    const ci = f.get("what") === "ci";
    setW({
      ...w,
      seq: w.seq + 1,
      sources: [
        ...rows,
        {
          id: `n${w.seq}`,
          name: ci ? `GitHub Actions: ${repo.split("/")[1]}` : repo,
          group: ci ? "CI logs" : "Repositories",
          last: null,
          on: true,
        },
      ],
    });
    setAdding(false);
    say(`Added ${repo}. Press Scan now to run the first scan.`);
  };
  return (
    <section>
      <Head title="Sources">
        <Button
          variant="outline"
          type="button"
          onClick={() => {
            const r = scan(
              w,
              rows.map((s) => s.id),
            );
            setW(r.world);
            say(r.msg);
          }}
        >
          <Icon name="search" />
          Scan all sources
        </Button>
        <Button
          type="button"
          aria-haspopup="dialog"
          title={free.length === 0 ? "Every repository from your GitHub connection is already a source." : undefined}
          onClick={() => setAdding(true)}
          disabled={free.length === 0}
        >
          <Icon name="plus" />
          Add a source
        </Button>
      </Head>
      {adding && (
        <Modal onClose={() => setAdding(false)} label="Add a source">
          <form className="contents" onSubmit={add} aria-label="Add a source">
            <ModalHeader>
              <ModalTitle>Add a source</ModalTitle>
              <ModalDescription>
                Repositories come from your GitHub connection in Integrations. Locksmith reads them and never changes
                them.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Repository
                  <RequiredMark />
                </span>
                <Dropdown aria-required name="repo" autoFocus>
                  {free.map((r) => (
                    <Option key={r}>{r}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Scan
                  <RequiredMark />
                </span>
                <Dropdown aria-required name="what">
                  <Option value="code">The code</Option>
                  <Option value="ci">Its build logs</Option>
                </Dropdown>
              </Label>
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={() => setAdding(false)}>
                Cancel
              </Button>
              <Button type="submit">Add source</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <p className="sc-note">
        <Icon name="shield" />
        Agent transcripts are scanned for secret patterns only. They are not stored.
      </p>
      {rows.length === 0 ? (
        <Empty icon="git">
          <b>Nothing is being scanned.</b> Add a repository from your GitHub connection to start.
        </Empty>
      ) : (
        GROUPS.map((g) => {
          const list = rows.filter((s) => s.group === g);
          return list.length === 0 ? null : (
            <Fragment key={g}>
              <h2 className="group-h">
                {g}
                <span className="n">{list.length}</span>
              </h2>
              <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
                {list.map((s) => {
                  const reason = offReason(s, w.settings);
                  const n = openCount(w, s.id);
                  return (
                    <li
                      key={s.id}
                      className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border sec-row"
                    >
                      <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground">
                        <Icon name={g === "Repositories" ? "git" : g === "CI logs" ? "run" : "s_terminal"} />
                      </span>
                      <div>
                        <span className="strong mono">{s.name}</span>
                        <p>{reason ?? `Last scan ${ago(s.last)}`}</p>
                      </div>
                      <span className="sec-meta">
                        <span className="cnt" data-open={n > 0}>
                          {n} open
                        </span>
                        <Switch
                          label={`Scan ${s.name}`}
                          checked={s.on && !(g === "Agent transcripts" && !w.settings.transcripts)}
                          disabled={g === "Agent transcripts" && !w.settings.transcripts}
                          onChange={(on) =>
                            setW({
                              ...w,
                              sources: rows.map((x) => (x.id === s.id ? { ...x, on: on } : x)),
                            })
                          }
                        />
                        <Button
                          variant="outline"
                          size="sm"
                          type="button"
                          disabled={!!reason}
                          aria-label={`Scan ${s.name} now`}
                          onClick={() => {
                            const r = scan(w, [s.id]);
                            setW(r.world);
                            say(`${s.name}: ${r.msg}`);
                          }}
                        >
                          Scan now
                        </Button>
                        <RowActions
                          name={s.name}
                          actions={[{ label: "Remove", run: () => setRemoving(s), danger: true }]}
                        />
                      </span>
                    </li>
                  );
                })}
              </ul>
            </Fragment>
          );
        })
      )}
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => {
          if (!removing) return;
          setW({ ...w, sources: rows.filter((x) => x.id !== removing.id) });
          say(`Removed ${removing.name}`);
        }}
        title={removing ? `Remove ${removing.name}?` : ""}
        confirmLabel="Remove"
      >
        Locksmith stops scanning it. You can add it again later.
      </ConfirmDialog>
    </section>
  );
}

/* ---------- Rules ---------- */
// What counts as a secret: the built-in detectors, and paths to skip.
function Rules({ say }: PageProps) {
  const [w, setW] = useWorld();
  const [path, setPath] = useState("");
  const count = (id: string) => w.findings.filter((f) => f.rule === id).length;
  const setPaths = (paths: string[], msg: (moved: number) => string) => {
    const r = reconcile(w, paths);
    setW(r.world);
    say(msg(r.moved));
  };
  return (
    <section>
      <Head title="Rules" />
      <h2 className="group-h">Built-in detectors</h2>
      <div className="table-wrap">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Detector</TableHead>
              <TableHead>What it looks for</TableHead>
              <TableHead className="num">Findings</TableHead>
              <TableHead>On</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {w.det.map((d) => (
              <TableRow key={d.id}>
                <TableCell className="strong">{d.name}</TableCell>
                <TableCell className="text-muted-foreground">{d.about}</TableCell>
                <TableCell className="num mono">{count(d.id)}</TableCell>
                <TableCell>
                  <Switch
                    label={`Detect ${d.name}`}
                    checked={d.on}
                    onChange={(on) => {
                      setW({ ...w, det: w.det.map((y) => (y.id === d.id ? { ...y, on } : y)) });
                      say(`${d.name} is ${on ? "on" : "off"}`);
                    }}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <h2 className="group-h">
        Ignored paths<span className="n">{w.paths.length}</span>
      </h2>
      <div className="sc-paths rounded-[14px] border border-border bg-card shadow-xs">
        <form
          className="sc-pathbar"
          onSubmit={(e) => {
            e.preventDefault();
            const p = path.trim();
            if (p && !w.paths.includes(p))
              setPaths([...w.paths, p], (n) =>
                n
                  ? `Ignoring ${p}. Moved ${plural(n, "finding")} to Not a secret.`
                  : `Ignoring ${p}. No open finding is in those files.`,
              );
            setPath("");
          }}
        >
          <Input
            aria-label="Path to ignore"
            placeholder="vendor/**"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            spellCheck={false}
            autoComplete="off"
          />
          <Button variant="outline" type="submit" disabled={!path.trim()}>
            Ignore path
          </Button>
        </form>
        {w.paths.length === 0 ? (
          <Empty icon="doc">
            <b>Every file is scanned.</b> Add a path such as <span className="mono">tests/fixtures/**</span> to skip
            sample data.
          </Empty>
        ) : (
          <ul className="list m-0 list-none p-0" aria-label="Ignored paths">
            {w.paths.map((p) => {
              const n = w.findings.filter((f) => ignored([p], f)).length;
              return (
                <li
                  key={p}
                  className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border sc-prow"
                >
                  <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground">
                    <Icon name="doc" />
                  </span>
                  <div>
                    <span className="strong mono">{p}</span>
                    <p>{n === 0 ? "No findings in these files" : `${plural(n, "finding")} in these files`}</p>
                  </div>
                  {/* Undoes itself by adding the path again, so it needs no confirmation and is not shown in red. */}
                  <RowActions
                    name={p}
                    actions={[
                      {
                        label: "Stop ignoring",
                        run: () =>
                          setPaths(
                            w.paths.filter((y) => y !== p),
                            (m) =>
                              m ? `Stopped ignoring ${p}. Reopened ${plural(m, "finding")}.` : `Stopped ignoring ${p}`,
                          ),
                      },
                    ]}
                  />
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}

/* ---------- Settings ---------- */

// When scans run and what Locksmith does on its own.
function SecuritySettings({ say }: PageProps) {
  const [w, setW] = useWorld();
  const saved = w.settings;
  const [s, setS] = useState<Settings>(saved);
  const dirty = JSON.stringify(s) !== JSON.stringify(saved);
  const sw = (k: keyof Settings, label: string) => (
    <Switch label={label} checked={s[k]} onChange={(on) => setS((x) => ({ ...x, [k]: on }))} />
  );
  const tCount = w.sources.filter((x) => x.group === "Agent transcripts").length;
  return (
    <form
      className="settings"
      onSubmit={(e) => {
        e.preventDefault();
        setW({ ...w, settings: s });
        say("Security settings saved");
      }}
    >
      <Head title="Settings" />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="sec-when">
        <h2 id="sec-when">When to scan</h2>
        <SettingRow title="Scan on every push" about="Checks the new commits on every branch as soon as they arrive.">
          {sw("onPush", "Scan on every push")}
        </SettingRow>
        <SettingRow
          title="Block a merge on a critical finding"
          about="A pull request cannot be merged while a secret that still works is in it."
        >
          {sw("blockMerge", "Block a merge on a critical finding")}
        </SettingRow>
        <SettingRow
          title="Scan agent transcripts"
          about={
            s.transcripts
              ? "Looks for secret patterns in what users paste to agents. Transcripts are not stored."
              : `Off. The ${plural(tCount, "transcript source")} on the Sources page ${tCount === 1 ? "is" : "are"} switched off until you turn this back on.`
          }
        >
          {sw("transcripts", "Scan agent transcripts")}
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="sec-after">
        <h2 id="sec-after">After a finding</h2>
        <SettingRow
          title="Open a rotation automatically"
          about="When a new finding matches a Locksmith secret, it arrives with a rotation already opened. You still approve the new value."
        >
          {sw("autoRotate", "Open a rotation automatically")}
        </SettingRow>
      </Card>
      {dirty && (
        <div className="savebar" role="status">
          <span>You have unsaved changes.</span>
          <Button variant="ghost" type="button" onClick={() => setS(saved)}>
            Discard
          </Button>
          <Button type="submit">Save changes</Button>
        </div>
      )}
    </form>
  );
}

export const pages: Pages = {
  "scan/findings": Findings,
  "scan/sources": Sources,
  "scan/rules": Rules,
  "scan/settings": SecuritySettings,
};
