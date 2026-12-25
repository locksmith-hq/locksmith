// Security > Scanning: what scans found, the repositories they run in, and what they leave out. The scan runs in the
// repository's own CI job and reports places, never keys (./security-data.ts). One finding's page is ./securityFinding.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockTitle,
} from "@locksmith-hq/ui/code-block";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { FilterBar } from "@locksmith-hq/ui/filter-bar";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { PagerBar } from "@locksmith-hq/ui/pager-bar";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Skeleton } from "@locksmith-hq/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { ScanFinding, ScanSettings, ScanSource } from "@locksmith/control-plane-client";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Empty, Head, Icon, Switch, When, plural, type PageProps, type Pages } from "../kit";
import { useLive } from "../live-updates";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { paid } from "../paid";
import { can } from "../permissions";
import RULES from "./scan-rules.json";
import {
  CONFIDENCE,
  STATES,
  call,
  reasonLabel,
  repositoryIn,
  ruleName,
  secs,
  stateLabel,
  useShown,
  workflowFor,
  type FindingState,
  type Shown,
} from "./security-data";
import { FINDINGS, FindingView, Path, Stored, Sure, findingHref } from "./securityFinding";
import "./security.css";

const SOURCES = "#/app/scan/sources";
const manages = () => can("scanning.manage");
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

const Loading = () => (
  <div className="grid gap-2" role="status" aria-label="Loading">
    {[0, 1, 2, 3].map((i) => (
      <Skeleton key={i} className="h-12 w-full" />
    ))}
  </div>
);
const NotRead = ({ what, again }: { what: string; again: () => void }) => (
  <EmptyState
    kind="error"
    title={`The ${what} could not be read`}
    action={
      <Button variant="outline" onClick={again}>
        Try again
      </Button>
    }
  />
);

/** What `ask` answers, read again when a scan reports. `undefined` while it loads, `null` when it could not be read. */
function useAsked<T>(ask: () => Promise<T>) {
  const [got, setGot] = useState<T | null>();
  const latest = useRef(ask);
  const read = useCallback(() => {
    latest.current().then(setGot, () => setGot((had) => had ?? null));
  }, []);
  useEffect(read, [read]);
  useLive("syncs", read);
  return [got, setGot, read] as const;
}

/* ---------- Findings ---------- */
const PAGE = 50;

function FindingList({ say }: Pick<PageProps, "say">) {
  const [shown, setShown] = useShown();
  const [sources] = useAsked(() => call((r) => r.listScanSources()));
  const [rows, setRows] = useState<ScanFinding[] | null>();
  const [next, setNext] = useState<string | null>(null);
  const [text, setText] = useState(shown.search);
  const [more, setMore] = useState(false);
  // Only the last question's answer is drawn.
  const asked = useRef(0);
  const list = useRef({ rows: [] as ScanFinding[], next: null as string | null, pages: 1, more: false });
  const tell = useRef(say);

  // `more` adds the next page. `again` reads the pages on screen once more, and one still on its way with them.
  const read = useCallback(
    async (how: "start" | "more" | "again" = "start") => {
      const mine = ++asked.current;
      const { state, source, confidence, search } = shown;
      const had = list.current;
      had.more = how === "more" || (how === "again" && had.more);
      setMore(had.more);
      const got = how === "more" ? [...had.rows] : [];
      let cursor = how === "more" ? had.next : null;
      let left = how === "again" ? had.pages + (had.more ? 1 : 0) : 1;
      try {
        do {
          const page = await call((r) =>
            r.listScanFindings({
              state,
              limit: PAGE,
              ...(source ? { source_id: source } : {}),
              ...(confidence ? { confidence } : {}),
              ...(search ? { search } : {}),
              ...(cursor ? { cursor } : {}),
            }),
          );
          if (mine !== asked.current) return;
          got.push(...page.items);
          cursor = page.next ?? null;
        } while (--left > 0 && cursor);
        const pages = how === "start" ? 1 : had.pages + (had.more ? 1 : 0);
        list.current = { rows: got, next: cursor, pages, more: false };
        setRows(got);
        setNext(cursor);
      } catch (e) {
        if (mine !== asked.current) return;
        // What is on screen stays when it could not be read again.
        if (how === "start") setRows(null);
        else if (had.more) tell.current(message(e));
        had.more = false;
      }
      setMore(false);
    },
    [shown],
  );
  useEffect(() => {
    void read();
  }, [read]);
  useLive("syncs", () => void read(rows ? "again" : "start"));
  useEffect(() => {
    if (text === shown.search) return;
    const t = setTimeout(() => setShown((s) => ({ ...s, search: text })), 250);
    return () => clearTimeout(t);
  }, [text, shown.search, setShown]);

  const names = sources?.map((s) => s.name) ?? [];
  const open = sources?.reduce((n, s) => n + s.open_findings, 0) ?? 0;
  const filtered = !!(shown.source || shown.confidence || shown.search);
  const levels = Object.entries(CONFIDENCE) as [NonNullable<Shown["confidence"]>, { label: string }][];
  const picked = {
    ...(shown.source ? { source: names.filter((n) => sources?.find((s) => s.name === n)?.id === shown.source) } : {}),
    ...(shown.confidence ? { confidence: [CONFIDENCE[shown.confidence].label] } : {}),
  };

  if (sources?.length === 0)
    return (
      <section>
        <Head title="Findings" />
        <EmptyState
          title="No repository is scanned yet"
          action={
            <Button asChild>
              <a href={SOURCES}>Add a repository</a>
            </Button>
          }
        >
          A scan runs in the repository&apos;s own CI job. Locksmith gets no access to the code.
        </EmptyState>
      </section>
    );
  return (
    <section>
      <Head title="Findings" />
      <div className="sc-filters">
        {/* Drawn once the repositories are known: its starting picks name them. */}
        <FilterBar
          key={sources ? "ready" : "waiting"}
          defaultValue={picked}
          filters={[
            { key: "source", label: "Repository", options: names, single: true },
            { key: "confidence", label: "Confidence", options: levels.map(([, l]) => l.label), single: true },
          ]}
          onChange={(v) =>
            setShown((s) => ({
              state: s.state,
              search: s.search,
              source: sources?.find((x) => x.name === v["source"]?.[0])?.id,
              confidence: levels.find(([, l]) => l.label === v["confidence"]?.[0])?.[0],
            }))
          }
        >
          <InputGroup className="h-8 w-full sm:w-64">
            <InputGroupAddon>
              <Icon name="search" />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search findings"
              value={text}
              maxLength={200}
              onChange={(e) => setText(e.target.value)}
              placeholder="File or rule"
              autoComplete="off"
              spellCheck={false}
            />
          </InputGroup>
        </FilterBar>
        <ToggleGroup
          type="single"
          value={shown.state}
          aria-label="Status"
          className="sc-status"
          onValueChange={(v) => v && setShown((s) => ({ ...s, state: v as FindingState }))}
        >
          {STATES.map(([id, label]) => (
            <ToggleGroupItem key={id} size="sm" value={id}>
              {label}
              {id === "open" && open > 0 && <span className="n">{open}</span>}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {rows === undefined ? (
        <Loading />
      ) : rows === null ? (
        <NotRead what="findings" again={() => void read()} />
      ) : rows.length === 0 ? (
        <Card variant="panel" className="panel block">
          <EmptyState
            size="compact"
            kind={filtered ? "no-results" : "first-use"}
            icon={<Icon name={filtered ? "search" : "shield"} />}
            title={
              filtered
                ? "No findings match"
                : shown.state === "open"
                  ? "No open findings"
                  : `No findings marked ${stateLabel(shown.state).toLowerCase()}`
            }
          >
            {filtered && "Change the search or the filters to see the rest."}
          </EmptyState>
        </Card>
      ) : (
        <>
          <div className="table-wrap">
            <Table className="fnd">
              <TableHeader>
                <TableRow>
                  <TableHead>Found</TableHead>
                  <TableHead>Where</TableHead>
                  <TableHead>First seen</TableHead>
                  <TableHead>Confidence</TableHead>
                  {shown.state !== "open" && <TableHead>Reason</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell>
                      <a className="strong" href={findingHref(f.id)}>
                        {ruleName(f.rule)}
                      </a>
                      {f.places > 1 && (
                        <div className="small text-muted-foreground">In {plural(f.places, "place")}</div>
                      )}
                      <Stored finding={f} />
                    </TableCell>
                    <TableCell>
                      {f.source}
                      <div className="mono small text-muted-foreground">
                        <Path p={`${f.path}:${f.line}`} />
                      </div>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      <When at={secs(f.first_seen_at)} />
                    </TableCell>
                    <TableCell>
                      <Sure level={f.confidence} />
                    </TableCell>
                    {shown.state !== "open" && <TableCell>{f.reason && reasonLabel(f.reason)}</TableCell>}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          {next && (
            <div className="mt-3 flex justify-center">
              <Button variant="outline" size="sm" disabled={more} onClick={() => void read("more")}>
                Show older findings
              </Button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

const Findings = (p: PageProps) =>
  p.sub ? <FindingView key={p.sub} id={p.sub} say={p.say} /> : <FindingList say={p.say} />;

/* ---------- Sources ---------- */

/** How a repository's scan is set up: one file to commit. */
function Workflow({ source, onClose }: { source: ScanSource; onClose: () => void }) {
  // The key found keys are sealed to; "" when they are not compared.
  const [sealKey, setSealKey] = useState<string>();
  const [off, setOff] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let gone = false;
    call(async (r) => ((await r.getScanSettings()).match_stored === false ? null : r.scanSealKeyDigest())).then(
      (k) => {
        if (gone) return;
        setOff(k === null);
        setSealKey(k ?? "");
      },
      (e: unknown) => {
        if (gone) return;
        setError(message(e));
        setSealKey("");
      },
    );
    return () => {
      gone = true;
    };
  }, []);
  const file = workflowFor(source.handle, sealKey);
  return (
    <Modal wide onClose={onClose}>
      <ModalHeader icon={<Icon name="git" />}>
        <ModalTitle>Scan {source.name}</ModalTitle>
        <ModalDescription>
          Commit this file to the default branch, then run it once from the Actions tab. The first run reads every
          commit; after that each push and pull request is scanned.
        </ModalDescription>
      </ModalHeader>
      <ModalBody className="grid content-start gap-3">
        {error && (
          <Alert variant="destructive">
            <AlertDescription>
              This file scans, but does not send found keys to be compared with your stored secrets. Setting that up
              failed: {error} Open this again to retry.
            </AlertDescription>
          </Alert>
        )}
        {off && (
          <Alert>
            <AlertDescription>
              Comparing found keys with stored secrets is off in Rules, so this file does not send them. If you turn it
              on, replace this file with a new copy.
            </AlertDescription>
          </Alert>
        )}
        {sealKey === undefined ? (
          <Loading />
        ) : (
          <CodeBlock size="sm">
            <CodeBlockHeader>
              <CodeBlockTitle>.github/workflows/secret-scan.yml</CodeBlockTitle>
              <CodeBlockActions>
                <CodeBlockCopyButton value={file} />
              </CodeBlockActions>
            </CodeBlockHeader>
            <CodeBlockContent className="max-h-72 overflow-auto" language="yaml">
              {file}
            </CodeBlockContent>
          </CodeBlock>
        )}
        <p className="m-0 text-[13px] text-muted-foreground">
          There is no secret in it: the job proves which repository it runs in with the identity GitHub gives it. Make{" "}
          <span className="mono">secret-scan</span> a required check to stop a merge that brings a key.
        </p>
      </ModalBody>
      <ModalFooter>
        <Button type="button" onClick={onClose}>
          Done
        </Button>
      </ModalFooter>
    </Modal>
  );
}

function AddSource({ onClose, onAdded }: { onClose: () => void; onAdded: (s: ScanSource) => void }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const save = async () => {
    const name = repositoryIn(text);
    if (!name) return setError("Write it as owner/name, or paste its address on GitHub.");
    setBusy(true);
    try {
      onAdded(await call((r) => r.createScanSource(name)));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };
  return (
    <Modal onClose={onClose} unsaved={text !== ""}>
      <form
        className="contents"
        aria-label="Add a repository"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <ModalHeader>
          <ModalTitle>Add a repository</ModalTitle>
          <ModalDescription>
            Its own CI job scans it, and Locksmith gets no access to the code. While comparing with stored secrets is on
            in Rules, found keys are sent sealed, compared in the gateway, and not kept.
          </ModalDescription>
        </ModalHeader>
        <ModalBody>
          <Field data-invalid={!!error}>
            <FieldLabel htmlFor="scan-repo" required>
              GitHub repository
            </FieldLabel>
            <Input
              id="scan-repo"
              className="mono"
              placeholder="owner/name"
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setError("");
              }}
              aria-invalid={!!error}
              required
              autoFocus
              autoComplete="off"
              spellCheck={false}
            />
            {error ? (
              <FieldError>{error}</FieldError>
            ) : (
              <FieldDescription>Next you get the workflow file to commit there.</FieldDescription>
            )}
          </Field>
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button variant="outline" type="button">
              Cancel
            </Button>
          </ModalClose>
          <Button type="submit" disabled={busy}>
            Add repository
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function Sources({ say }: PageProps) {
  const [rows, setRows, read] = useAsked(() => call((r) => r.listScanSources()));
  const [, setShown] = useShown();
  const [adding, setAdding] = useState(false);
  const [setup, setSetup] = useState<ScanSource | null>(null);
  const [removing, setRemoving] = useState<ScanSource | null>(null);
  const add = manages() && (
    <Button type="button" aria-haspopup="dialog" onClick={() => setAdding(true)}>
      <Icon name="plus" />
      Add repository
    </Button>
  );
  const remove = (s: ScanSource) =>
    call((r) => r.deleteScanSource(s.id)).then(
      () => {
        setRows((had) => had?.filter((x) => x.id !== s.id));
        setShown((f) => (f.source === s.id ? { ...f, source: undefined } : f));
        say(`Removed ${s.name}`);
      },
      (e: unknown) => say(message(e)),
    );
  return (
    <section>
      <Head title="Sources">{!!rows?.length && add}</Head>
      {rows === undefined ? (
        <Loading />
      ) : rows === null ? (
        <NotRead what="repositories" again={read} />
      ) : rows.length === 0 ? (
        <EmptyState title="No repository is scanned yet" action={add || undefined}>
          Add one, then commit the workflow file you get. The scan runs in the repository&apos;s own CI job.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Repository</TableHead>
                <TableHead>Last report</TableHead>
                <TableHead>Open findings</TableHead>
                {manages() && (
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((s) => (
                <TableRow key={s.id}>
                  <TableCell className="strong">{s.name}</TableCell>
                  <TableCell className="text-muted-foreground">
                    {s.last_report_at ? (
                      <>
                        <When at={secs(s.last_report_at)} />
                        {s.last_commit && <span className="mono small"> at {s.last_commit.slice(0, 7)}</span>}
                      </>
                    ) : manages() ? (
                      <Button
                        variant="link"
                        size="sm"
                        className="h-auto p-0"
                        aria-haspopup="dialog"
                        onClick={() => setSetup(s)}
                      >
                        Set up its workflow
                      </Button>
                    ) : (
                      "Never"
                    )}
                  </TableCell>
                  <TableCell>
                    {s.open_findings > 0 ? (
                      <a
                        className="strong"
                        href={FINDINGS}
                        aria-label={`${plural(s.open_findings, "open finding")} in ${s.name}`}
                        onClick={() => setShown({ state: "open", source: s.id, search: "" })}
                      >
                        {s.open_findings}
                      </a>
                    ) : (
                      <span className="text-muted-foreground">{s.last_report_at ? "None" : ""}</span>
                    )}
                  </TableCell>
                  {manages() && (
                    <TableCell className="text-right">
                      <RowActions
                        name={s.name}
                        actions={[
                          { label: "Workflow file", run: () => setSetup(s) },
                          { label: "Remove", run: () => setRemoving(s), danger: true },
                        ]}
                      />
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {adding && (
        <AddSource
          onClose={() => setAdding(false)}
          onAdded={(s) => {
            setAdding(false);
            setSetup(s);
            read();
          }}
        />
      )}
      {setup && <Workflow source={setup} onClose={() => setSetup(null)} />}
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => {
          if (removing) void remove(removing);
        }}
        title={removing ? `Remove ${removing.name}?` : ""}
        confirmLabel="Remove"
      >
        Its findings go with it, and reports from its workflow are refused. Delete the workflow file from the repository
        too.
      </ConfirmDialog>
    </section>
  );
}

/* ---------- Rules ---------- */

function Rules({ say }: PageProps) {
  const [saved, setSaved, read] = useAsked<ScanSettings>(() => call((r) => r.getScanSettings()));
  const [q, setQ] = useState("");
  const [offOnly, setOffOnly] = useState(false);
  const [at, setAt] = useState({ page: 1, size: 25 });
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState(false);

  let body: ReactNode;
  if (saved === undefined) body = <Loading />;
  else if (saved === null) body = <NotRead what="rules" again={read} />;
  else {
    const off = new Set(saved.rules_off);
    // The settings are saved whole, so one change is made to what they are now, not to what this page last read.
    const save = (change: (now: ScanSettings) => ScanSettings, done: string) => {
      setBusy(true);
      return call(async (r) => r.setScanSettings(change(await r.getScanSettings())))
        .then(
          (now) => {
            setSaved(now);
            say(done);
            return true;
          },
          (e: unknown) => {
            say(message(e));
            return false;
          },
        )
        .finally(() => setBusy(false));
    };
    const needle = q.trim().toLowerCase();
    // A rule that is off stays on the list when this console no longer knows it, so it can be turned on again.
    const found = [...new Set([...RULES, ...saved.rules_off])]
      .map((id) => ({ id, name: ruleName(id) }))
      .filter((r) => (!offOnly || off.has(r.id)) && (r.id.includes(needle) || r.name.toLowerCase().includes(needle)))
      .sort((a, b) => a.name.localeCompare(b.name, "en", { sensitivity: "base" }));
    const page = Math.min(at.page, Math.max(1, Math.ceil(found.length / at.size)));
    const locked = !manages() || busy;
    // Rotating a leaked secret by itself is not in the open build: its row comes from a build that has it.
    const Rotate = paid.pages["scan/rotate"];
    body = (
      <>
        <Card variant="panel" className="panel block mb-6" role="region" aria-labelledby="sc-stored">
          <h2 id="sc-stored">Stored secrets</h2>
          <SettingRow
            title="Compare found keys with stored secrets"
            about="Shows which secret leaked and whether it is still in use. Scans send the keys sealed, so only the gateway can open them, and it keeps none. It needs a workflow file copied from Sources while this is on, so replace older ones."
          >
            <Switch
              label="Compare found keys with stored secrets"
              checked={saved.match_stored !== false}
              disabled={locked}
              onChange={(on) =>
                void save(
                  (now) => ({ ...now, match_stored: on }),
                  on
                    ? "Comparing is on. Copy each workflow file from Sources again"
                    : "Found keys are not compared any more",
                )
              }
            />
          </SettingRow>
          {Rotate && <Rotate say={say} comparing={saved.match_stored !== false} />}
        </Card>
        <div className="sc-filters">
          <InputGroup className="h-8 w-full sm:w-64">
            <InputGroupAddon>
              <Icon name="search" />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search rules"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setAt((a) => ({ ...a, page: 1 }));
              }}
              placeholder="Service or kind of key"
              autoComplete="off"
              spellCheck={false}
            />
          </InputGroup>
          <ToggleGroup
            type="single"
            value={offOnly ? "off" : "all"}
            aria-label="Rules shown"
            className="sc-status"
            onValueChange={(v) => {
              if (!v) return;
              setOffOnly(v === "off");
              setAt((a) => ({ ...a, page: 1 }));
            }}
          >
            <ToggleGroupItem size="sm" value="all">
              All<span className="n">{RULES.length}</span>
            </ToggleGroupItem>
            <ToggleGroupItem size="sm" value="off">
              Off<span className="n">{off.size}</span>
            </ToggleGroupItem>
          </ToggleGroup>
        </div>
        {found.length === 0 ? (
          <Card variant="panel" className="panel block">
            <EmptyState size="compact" kind="no-results" title={needle ? "No rules match" : "Every rule is on"} />
          </Card>
        ) : (
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Rule</TableHead>
                  <TableHead>ID</TableHead>
                  <TableHead>On</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {found.slice((page - 1) * at.size, page * at.size).map((r) => (
                  <TableRow key={r.id}>
                    <TableCell className="strong">{r.name}</TableCell>
                    <TableCell className="mono small text-muted-foreground">{r.id}</TableCell>
                    <TableCell>
                      <Switch
                        label={`Look for ${r.name}`}
                        checked={!off.has(r.id)}
                        disabled={locked}
                        onChange={(on) =>
                          void save(
                            (now) => ({
                              ...now,
                              rules_off: on
                                ? now.rules_off.filter((x) => x !== r.id)
                                : [...now.rules_off.filter((x) => x !== r.id), r.id],
                            }),
                            `${r.name} is ${on ? "on" : "off"} from the next scan`,
                          )
                        }
                      />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <PagerBar
              total={found.length}
              noun="rules"
              page={page}
              size={at.size}
              onPageChange={(p, size) => setAt({ page: p, size })}
            />
          </div>
        )}
        <h2 className="group-h">
          Ignored paths<span className="n">{saved.ignore_paths.length}</span>
        </h2>
        <div className="sc-paths rounded-[14px] border border-border bg-card shadow-xs">
          {manages() && (
            <form
              className="sc-pathbar"
              aria-label="Ignore a path"
              onSubmit={(e) => {
                e.preventDefault();
                const p = path.trim();
                if (!p || saved.ignore_paths.includes(p)) return setPath("");
                void save(
                  (now) => ({ ...now, ignore_paths: [...now.ignore_paths.filter((x) => x !== p), p] }),
                  `Ignoring ${p} from the next scan`,
                ).then((ok) => ok && setPath(""));
              }}
            >
              <Input
                aria-label="Path to ignore"
                placeholder="vendor/**"
                value={path}
                maxLength={1024}
                onChange={(e) => setPath(e.target.value)}
                spellCheck={false}
                autoComplete="off"
              />
              <Button variant="outline" type="submit" disabled={!path.trim() || busy}>
                Ignore path
              </Button>
            </form>
          )}
          {saved.ignore_paths.length === 0 ? (
            <Empty icon="doc">
              <b>Every file is scanned.</b> Paths are written as in .gitignore, such as{" "}
              <span className="mono">tests/fixtures/</span>.
            </Empty>
          ) : (
            <ul className="list m-0 list-none p-0" aria-label="Ignored paths">
              {saved.ignore_paths.map((p) => (
                <li
                  key={p}
                  className="row flex items-center justify-between gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
                >
                  <span className="mono min-w-0 break-all">{p}</span>
                  {/* Adding the path again undoes it, so it asks nothing first and is not shown in red. */}
                  {manages() && (
                    <RowActions
                      name={p}
                      actions={[
                        {
                          label: "Stop ignoring",
                          run: () => {
                            if (!busy)
                              void save(
                                (now) => ({ ...now, ignore_paths: now.ignore_paths.filter((x) => x !== p) }),
                                `${p} is scanned from the next scan`,
                              );
                          },
                        },
                      ]}
                    />
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </>
    );
  }
  return (
    <section>
      <Head title="Rules" />
      {saved && !manages() && (
        <Alert className="mb-4">
          <AlertDescription>Only users who manage secret scanning can change these.</AlertDescription>
        </Alert>
      )}
      {body}
    </section>
  );
}

/** Behind the permission the API asks for, so a user without it is told so and nothing is asked. */
const viewing = (Page: (p: PageProps) => ReactNode) => (p: PageProps) =>
  can("scanning.view") ? (
    <Page {...p} />
  ) : (
    <EmptyState kind="no-access" title="You do not have access to this page">
      Ask a workspace owner or admin for a role that opens it.
    </EmptyState>
  );

export const pages: Pages = {
  "scan/findings": viewing(Findings),
  "scan/sources": viewing(Sources),
  "scan/rules": viewing(Rules),
};
