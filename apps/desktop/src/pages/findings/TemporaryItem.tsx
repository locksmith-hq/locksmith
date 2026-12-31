// The page of one secret in a temporary file: all that was recorded of the file, also after it was deleted. Its secrets
// never were (`findings/temporary-<key>`).
import { useEffect, useState } from "react";
import {
  AppWindow,
  Clock,
  FileInput,
  FilePlus2,
  FileText,
  FolderGit2,
  KeyRound,
  Pencil,
  Radio,
  RotateCcw,
  HardDrive,
  SquareArrowOutUpRight,
  Terminal,
  Trash2,
  X,
  type LucideIcon,
} from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { Pill } from "@locksmith-hq/ui/pill";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { messageOf } from "../../lib/bridge";
import { home } from "../recordings/recordings-moments";
import { plain } from "../recordings/recordings-model";
import { readsFrom } from "../recordings/recordings-search";
import { AgentIcon } from "../recordings/recordings-table";
import { Crumbs } from "./Crumbs";
import { Facts, File, Known, Mono } from "./Details";
import { kindOf } from "./kind";
import { Part } from "./Lines";
import { useFindings } from "./store";
import { about, dismiss, goneOf, isLeft, pathOf, runOf, secretOf, useTemporary, type About, type Saved } from "./saved";
import { useFile } from "./TakeOut";

type Go = (page: string) => void;

export function TemporaryItem({ id, go }: { id: string; go: Go }) {
  const { data, error, again } = useTemporary();
  const { open, remove, failed, setFailed, dialog } = useFile(again);
  const s = data?.find((x) => x.key === id);
  const put = async () => {
    setFailed(undefined);
    try {
      await dismiss([s!], !s!.dismissed);
      if (!s!.dismissed) return go("findings");
    } catch (e) {
      setFailed(messageOf(e));
    }
    again();
  };
  const why = failed ?? (data === undefined ? error : undefined);
  return (
    <>
      <Crumbs go={go}>{s ? pathOf(s.path) : "Temporary file"}</Crumbs>
      <PageHeader title={s ? secretOf(s) : "Temporary file"}>
        {s && (
          <div className="flex flex-none gap-2">
            {s.dismissed && <Pill>Dismissed</Pill>}
            <Pill tone={isLeft(s) ? "warning" : undefined}>{goneOf(s)}</Pill>
          </div>
        )}
      </PageHeader>
      {why && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{why}</AlertDescription>
        </Alert>
      )}
      {data === undefined && !error && <Loader label="Reading the recordings" />}
      {data !== undefined && !s && (
        <EmptyState
          title="This is no longer listed"
          action={
            <Button type="button" variant="outline" onClick={() => go("findings")}>
              All findings
            </Button>
          }
        >
          Its recording is no longer on this computer.
        </EmptyState>
      )}
      {s && <What of={s} all={data!} put={() => void put()} show={() => open(s)} remove={() => remove(s)} go={go} />}
      {dialog}
    </>
  );
}

const Link = ({ children, dir, onClick }: { children: string; dir?: "ltr" | "rtl"; onClick: () => void }) => (
  <button
    type="button"
    dir={dir}
    className="rounded-sm text-left underline decoration-border underline-offset-4 outline-none hover:decoration-current focus-visible:ring-3 focus-visible:ring-ring/50"
    onClick={onClick}
  >
    {children}
  </button>
);

/** What the state of the file means for the user. */
function adviceOf(s: Saved): string {
  if (s.state === "there")
    return "Any program on this computer can read this file. Remove the secret from it, or delete the file if nothing needs it.";
  if (s.state === "removed") return "The secret is no longer in this file. Programs could read it until then.";
  if (s.state === "moved")
    return `It is no temporary file any more. It was moved to ${pathOf(s.moved_to!)}, and any program that can read that file can read the secret.`;
  return "The file is deleted, so there is nothing to remove. Programs could read it until then.";
}

interface Shown {
  of: Saved;
  all: Saved[];
  put: () => void;
  show: () => void;
  remove: () => void;
  go: Go;
}

function What({ of: s, all, put, show, remove, go }: Shown) {
  const [is, setIs] = useState<{ about?: About; error?: string }>({});
  useEffect(() => {
    let left = false;
    about(s.key).then(
      (read) => !left && setIs({ about: read }),
      (e: unknown) => !left && setIs({ error: messageOf(e) }),
    );
    return () => {
      left = true;
    };
  }, [s.key, s.state]);
  const { report } = useFindings();
  const run = runOf(s);
  const from = s.from && pathOf(s.from);
  // The finding of the same key when there is one, or else of its file.
  const same = report?.findings.filter((f) => f.file === from) ?? [];
  const finding = same.find((f) => f.change?.name === s.name) ?? same[0];
  const others = all.filter((x) => x.key !== s.key && x.recording === s.recording && x.path === s.path);
  const actions = [
    ...(s.state === "there" ? [{ label: "Open file", icon: SquareArrowOutUpRight, run: show }] : []),
    s.dismissed ? { label: "Restore", icon: RotateCcw, run: put } : { label: "Dismiss", icon: X, run: put },
    ...(s.state === "there" ? [{ label: "Remove secret", icon: Trash2, danger: true, run: remove }] : []),
  ];
  return (
    <>
      <File file={pathOf(s.path)} actions={actions}>
        <Text is={is} />
        <p className="border-t border-border px-4 py-3 text-sm leading-6 text-muted-foreground">{adviceOf(s)}</p>
      </File>
      <Facts>
        {s.kind && s.name && (
          <Known icon={KeyRound} label="Type">
            {kindOf(s.kind)}
          </Known>
        )}
        {from && (
          <Known icon={FileInput} label="Copied from">
            {finding ? <Link onClick={() => go(`findings/${finding.page}`)}>{from}</Link> : from}
          </Known>
        )}
        <Known icon={Radio} label="Recording">
          <Link dir={readsFrom(run.title)} onClick={() => go(`recordings/${s.recording}`)}>
            {run.title}
          </Link>
        </Known>
        <Known icon={AppWindow} label="Agent">
          <span className="inline-flex items-center gap-2">
            <AgentIcon agent={run.agent} size={18} />
            <span aria-hidden="true">{run.agent}</span>
          </span>
        </Known>
        {run.project && (
          <Known icon={FolderGit2} label="Project">
            {run.project}
          </Known>
        )}
        {s.program && (
          <Known icon={Terminal} label="Program">
            <Mono>{plain(s.program)}</Mono>
          </Known>
        )}
        <Known icon={Clock} label="Saved">
          <TimeStamp at={s.at} />
        </Known>
        {s.gone_at !== null && (
          <Known icon={Trash2} label={s.state === "moved" ? "Moved" : "Deleted"}>
            <TimeStamp at={s.gone_at} />
          </Known>
        )}
        {is.about?.size != null && (
          <Known icon={HardDrive} label="Size">
            {sizeOf(is.about.size)}
          </Known>
        )}
        {others.length > 0 && (
          <Known icon={KeyRound} label="Also in this file">
            <span className="flex flex-col items-start gap-1">
              {others.map((o) => (
                <Link key={o.key} onClick={() => go(`findings/temporary-${o.key}`)}>
                  {secretOf(o)}
                </Link>
              ))}
            </span>
          </Known>
        )}
      </Facts>
      <History of={is.about} />
    </>
  );
}

const sizeOf = (bytes: number) =>
  bytes < 1024
    ? `${bytes} ${bytes === 1 ? "byte" : "bytes"}`
    : bytes < 1024 * 1024
      ? `${(bytes / 1024).toFixed(1)} KB`
      : `${(bytes / 1024 / 1024).toFixed(1)} MB`;

function Text({ is }: { is: { about?: About; error?: string } }) {
  if (is.error) return <p className="px-4 py-3 text-sm text-muted-foreground">{is.error}</p>;
  if (!is.about) return <Loader label="Reading the recording" />;
  if (!is.about.text)
    return <p className="px-4 py-3 text-sm text-muted-foreground">What else was in the file was not recorded.</p>;
  return (
    <pre
      aria-label="What was in the file"
      tabIndex={0}
      className="m-0 max-h-96 overflow-auto px-4 py-3 font-mono text-[0.8125rem] leading-7 wrap-anywhere whitespace-pre-wrap"
    >
      {plain(is.about.text)
        .trimEnd()
        .split("[REDACTED]")
        .flatMap((text, i) => (i ? [<Part key={`${i}k`} part="key" />, text] : [text]))}
    </pre>
  );
}

const DID: Record<About["events"][number]["did"], { label: string; icon: LucideIcon }> = {
  created: { label: "Created", icon: FilePlus2 },
  written: { label: "Written", icon: Pencil },
  read: { label: "Read", icon: FileText },
  renamed: { label: "Renamed", icon: FileInput },
  deleted: { label: "Deleted", icon: Trash2 },
};

function History({ of }: { of?: About }) {
  if (!of?.events.length) return null;
  return (
    <section className="mt-8" aria-label="What happened to the file">
      <h2 className="mb-2 text-base font-semibold">What happened to the file</h2>
      <ol className="m-0 list-none divide-y rounded-lg border bg-card p-0">
        {of.events.map((e, i) => {
          const { label, icon: Icon } = DID[e.did];
          return (
            <li key={i} className="flex min-h-11 items-start gap-3 px-3 py-2.5 text-sm">
              <Icon className="mt-0.5 size-4 flex-none text-muted-foreground" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p>
                  <span className="font-medium">{label}</span>
                  {e.other && ` to ${pathOf(e.other)}`}
                  {e.program && <span className="text-muted-foreground"> by {plain(e.program)}</span>}
                </p>
                {e.command && (
                  <code className="mt-0.5 line-clamp-3 font-mono text-xs leading-5 text-muted-foreground wrap-anywhere">
                    {home(plain(e.command))}
                  </code>
                )}
              </div>
              <span className="flex-none text-xs text-muted-foreground">
                <TimeStamp at={e.at} />
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
