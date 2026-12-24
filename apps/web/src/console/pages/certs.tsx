// Certificates product: your own certificate authorities. Overview, the certificates they
// issued, and the authorities themselves. Reads and writes the control plane's `/v1/pki` when the console is connected
// to one, and sample rows otherwise (./certs-data). Expiry alerts (Team) and outside roots (Enterprise) are paid pages.
import { localDate, localDateTime } from "../time";
import { DocsLink } from "../docs";
import { can } from "../permissions";
import { FormSteps } from "../FormSteps";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockTitle,
} from "@locksmith-hq/ui/code-block";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { FilterBar, type Filter, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Pill } from "@locksmith-hq/ui/pill";
import { Stat } from "@locksmith-hq/ui/stat";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { Search } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Bar, BarChart, CartesianGrid, Cell, XAxis, YAxis } from "recharts";
import { Dropdown, Option } from "../../Dropdown";
import { Crumbs, Head, Icon, NOW, days, inTime, plural, type PageProps, type Pages } from "../kit";
import {
  ALGORITHMS,
  PROFILES,
  REASONS,
  algorithmName,
  allNames,
  authorityStatus,
  canIssue,
  canSignIntermediate,
  certStatus,
  chainOf,
  createAuthority,
  csrProblem,
  daysLeft,
  disable,
  dnsProblem,
  filterCerts,
  issue,
  load,
  mainName,
  profileName,
  reasonName,
  revoke,
  save,
  secs,
  summary,
  tree,
  usePki,
  type Authority,
  type AuthorityStatus,
  type CertStatus,
  type Certificate,
} from "./certs-data";
import { usePaging } from "./kms-parts";
import "../settings.css";
import "./kms.css";
import "./certs.css";

/** Makes a new key and a request for it; the key stays in the folder it runs in. */
const CSR_COMMAND = `openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\
  -keyout server.key -out server.csr -subj "/CN=api.acme.example" \\
  -addext "subjectAltName=DNS:api.acme.example"`;

type Say = PageProps["say"];
/** How many of the certificates that end soon the overview lists by name. */
const NEED = 5;
const href = (tab: string, id?: string) => `#/app/certs/${tab}${id ? `/${encodeURIComponent(id)}` : ""}`;
const day = (iso: string | null | undefined) => (iso ? localDate(iso) : "—");
/** Date and time in the zone the viewer chose (their browser's by default), labelled with the zone. */
const when = (iso: string | null | undefined) => (iso ? localDateTime(iso, { zone: true }) : "—");
/** "in 12d", "ended 3d ago". */
const until = (iso: string | null | undefined) => {
  const t = secs(iso);
  if (t === null) return "";
  return t > NOW ? inTime(t) : `ended ${days(Math.max(0, Math.floor((NOW - t) / 86400)))} ago`;
};
/** "A1:B2:C3:…", the first bytes of a fingerprint, as people compare them. */
const short = (hex: string, bytes = 8) =>
  (hex.match(/../g) ?? []).slice(0, bytes).join(":").toUpperCase() + (hex.length > bytes * 2 ? ":…" : "");
const kindName = (a: Authority) =>
  a.kind === "root" ? "Root" : a.kind === "external" ? "Under an outside root" : "Intermediate";

const TONE: Record<CertStatus | AuthorityStatus, "live" | "warning" | "danger" | undefined> = {
  Valid: "live",
  Active: "live",
  "Ends soon": "warning",
  "Waiting for certificate": "warning",
  Expired: "danger",
  Revoked: "danger",
  "Turned off": undefined,
};
const Status = ({ s }: { s: CertStatus | AuthorityStatus }) => <Pill tone={TONE[s]}>{s}</Pill>;

/** An algorithm or key, by the name people know it by. */
function Algo({ id }: { id: string }) {
  return <span className="mono">{algorithmName(id)}</span>;
}

/** Reads the data once when a page opens (connected); the pages say so while it loads or when it failed. */
function useLoaded() {
  const [pki] = usePki();
  useEffect(() => {
    void load();
  }, []);
  return pki;
}
function Failed({ error }: { error?: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription>
        Certificates could not be read: {error ?? "the API did not answer"}. Reload to try again.
      </AlertDescription>
    </Alert>
  );
}

/**
 * "Issue certificate", or, while no authority can sign, the button turned off with the reason in a tooltip. A button
 * that is off takes no hover or focus, so the span around it does; a tap opens the tooltip too.
 */
function IssueButton({ pki, onIssue }: { pki: ReturnType<typeof useLoaded>; onIssue: () => void }) {
  const [open, setOpen] = useState(false);
  if (!can("certificates.manage")) return null;
  const ready = pki.state === "ready";
  if (!ready || pki.authorities.some((a) => canIssue(pki.authorities, a.id)))
    return (
      <Button onClick={onIssue} disabled={!ready}>
        Issue certificate
      </Button>
    );
  return (
    <TooltipProvider>
      <Tooltip open={open} onOpenChange={setOpen}>
        <TooltipTrigger
          asChild
          onPointerDown={(e) => e.preventDefault()}
          onClick={(e) => {
            e.preventDefault(); // Radix closes the tooltip on a click.
            setOpen(true);
          }}
        >
          <span className="ct-issue-off" role="group" aria-label="Issue certificate" tabIndex={0}>
            <Button disabled>Issue certificate</Button>
          </span>
        </TooltipTrigger>
        <TooltipContent side="bottom" sideOffset={6}>
          {pki.authorities.length === 0 ? "Make an authority first" : "No authority is active to sign it"}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// Overview: counts, what needs someone (first, so it is seen without scrolling), what ends when, which keys are in use.

const one = (label: string): ChartConfig => ({
  count: { label, color: "var(--chart-1)" },
});
const axis = { tickLine: false, axisLine: false, fontSize: 12 } as const;

function HBars({ rows, label, empty }: { rows: { name: string; count: number }[]; label: string; empty: string }) {
  if (rows.length === 0) return <p className="text-muted-foreground small m-0">{empty}</p>;
  // shortcut: ~8px a character at the 12px mono tick size; measure the text if the chart font changes.
  const labelWidth = Math.min(240, 20 + 8 * Math.max(...rows.map((r) => r.name.length)));
  return (
    <ChartContainer config={one(label)} className="w-full" style={{ height: Math.max(120, rows.length * 34 + 24) }}>
      <BarChart data={rows} layout="vertical" margin={{ left: 0, right: 12 }}>
        <CartesianGrid horizontal={false} />
        <XAxis type="number" allowDecimals={false} {...axis} />
        {/* Wide enough for the longest name, so a hybrid key such as "ML-DSA-65 + ECDSA P-256" is not cut. */}
        <YAxis type="category" dataKey="name" width={labelWidth} {...axis} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={4} maxBarSize={20} />
      </BarChart>
    </ChartContainer>
  );
}

function Overview({ say }: PageProps) {
  const pki = useLoaded();
  const [issuing, setIssuing] = useState(false);
  if (pki.state === "error") return <Failed error={pki.error} />;
  const s = summary(pki.certificates, pki.authorities);
  const soon = pki.certificates
    .filter((c) => certStatus(c) === "Ends soon")
    .sort((a, b) => Date.parse(a.not_after) - Date.parse(b.not_after));
  const pending = pki.authorities.filter((a) => a.status === "pending");
  const nameOf = (id: string) => pki.authorities.find((a) => a.id === id)?.name ?? id;
  const busy = pki.state === "loading";
  return (
    <section className="ct-page">
      <Head title="Certificates">
        <IssueButton pki={pki} onIssue={() => setIssuing(true)} />
      </Head>
      <div className="ct-stats">
        <Stat
          label="Certificates in use"
          value={busy ? "…" : s.live}
          note={`${s.expired} expired, ${s.revoked} revoked`}
        />
        <Stat label="Issued in 30 days" value={busy ? "…" : s.issued30} note="New certificates this month" />
        <Stat
          label="End within 30 days"
          value={busy ? "…" : s.soon}
          tone={s.soon ? "warning" : undefined}
          note="Issue new ones before they end"
        />
        <Stat label="Active authorities" value={busy ? "…" : s.authorities} note="Signing certificates now" />
      </div>
      {pki.certificates.length === 0 && !busy ? (
        <EmptyState
          title="No certificates yet"
          action={
            pki.authorities.length ? (
              <IssueButton pki={pki} onIssue={() => setIssuing(true)} />
            ) : !can("certificates.manage") ? undefined : (
              <Button asChild>
                <a href={href("authorities")}>Make an authority</a>
              </Button>
            )
          }
        >
          {pki.authorities.length
            ? "Issue the first one from a certificate request."
            : "Start with a root authority. It signs the authorities and certificates under it."}
        </EmptyState>
      ) : (
        <div className="ct-grid">
          <Card variant="panel" className="panel block ct-need-card" role="region" aria-labelledby="ov-need">
            <div className="ct-card-head">
              <h2 id="ov-need" className="ct-card-h">
                Needs attention
              </h2>
              {soon.length > 0 && (
                <a className="ct-link ct-more small" href={href("certificates")}>
                  All certificates
                </a>
              )}
            </div>
            {soon.length + pending.length === 0 ? (
              <p className="text-muted-foreground small m-0">
                Nothing ends within 30 days, and no authority is waiting.
              </p>
            ) : (
              <>
                {soon.length > 0 && (
                  <p className="text-muted-foreground small ct-card-sub">
                    {plural(soon.length, "certificate")} {soon.length === 1 ? "ends" : "end"} within 30 days. Issue new
                    ones before they do.
                  </p>
                )}
                <ul className="ct-need">
                  {pending.map((a) => (
                    <li key={a.id}>
                      <span className="ct-need-name">
                        <a className="ct-link" href={href("authorities", a.id)}>
                          {a.name}
                        </a>
                        <span className="text-muted-foreground small">Needs its certificate from the outside root</span>
                      </span>
                      <Status s="Waiting for certificate" />
                    </li>
                  ))}
                  {soon.slice(0, NEED).map((c) => (
                    <li key={c.id}>
                      <span className="ct-need-name">
                        <a className="ct-link mono" href={href("certificates", c.id)}>
                          {mainName(c)}
                        </a>
                        <span className="text-muted-foreground small">{nameOf(c.ca_id)}</span>
                      </span>
                      <span className="ct-need-when">
                        <span className="small">{day(c.not_after)}</span>
                        <span className="ct-left" data-near={(daysLeft(c.not_after) ?? 0) <= 7 || undefined}>
                          {until(c.not_after)}
                        </span>
                      </span>
                    </li>
                  ))}
                </ul>
                {soon.length > NEED && (
                  <a className="ct-link ct-more small ct-gap inline-block" href={href("certificates")}>
                    {plural(soon.length - NEED, "more certificate")} {soon.length - NEED === 1 ? "ends" : "end"} within
                    30 days
                  </a>
                )}
              </>
            )}
          </Card>
          <Card variant="panel" className="panel block ct-chart-card" role="region" aria-labelledby="ov-weeks">
            <div className="ct-card-head">
              <h2 id="ov-weeks" className="ct-card-h">
                Ending in the next 13 weeks
              </h2>
              <span className="ct-legend" aria-hidden="true">
                <span>
                  <i data-k="soon" />
                  Within 30 days
                </span>
                <span>
                  <i />
                  Later
                </span>
              </span>
            </div>
            <p className="text-muted-foreground small ct-card-sub">Certificates in use, by the week they end.</p>
            <ChartContainer config={one("Certificates")} className="ct-chart w-full">
              <BarChart data={s.weeks} margin={{ left: 0, right: 8, top: 8 }}>
                <CartesianGrid vertical={false} />
                {/* On a narrow screen not every week fits: recharts keeps the first and last and skips what would touch. */}
                <XAxis dataKey="week" {...axis} interval="preserveStartEnd" minTickGap={12} />
                <YAxis allowDecimals={false} width={28} {...axis} />
                <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
                <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} maxBarSize={40}>
                  {/* A week that starts within 30 days is the one to act on now: the same amber as the count above. */}
                  {s.weeks.map((w, i) => (
                    <Cell key={w.week} fill={i * 7 < 30 ? "var(--warning)" : "var(--color-count)"} />
                  ))}
                </Bar>
              </BarChart>
            </ChartContainer>
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-labelledby="ov-keys">
            <h2 id="ov-keys" className="ct-card-h">
              Keys in use
            </h2>
            <HBars rows={s.keys} label="Certificates" empty="No certificate is in use." />
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-labelledby="ov-by">
            <h2 id="ov-by" className="ct-card-h">
              Issued by
            </h2>
            <HBars rows={s.issuedBy} label="Certificates" empty="No authority has a certificate in use." />
          </Card>
        </div>
      )}
      <IssueDialog open={issuing} onClose={() => setIssuing(false)} say={say} />
    </section>
  );
}

// Certificates: the list, with filters and pages, and one certificate.

function CertList({ say }: { say: Say }) {
  const pki = useLoaded();
  const [q, setQ] = useState("");
  const [f, setF] = useState<FilterValue>({});
  const [issuing, setIssuing] = useState(false);
  const matched = filterCerts(pki.certificates, pki.authorities, { q, ...f });
  // The same pager, page sizes and counts as every other list in the console's product pages.
  const { view, pager } = usePaging(matched, JSON.stringify([q, f]), "certificate");
  if (pki.state === "error") return <Failed error={pki.error} />;
  const nameOf = (id: string) => pki.authorities.find((a) => a.id === id)?.name ?? id;
  const filters: Filter[] = [
    {
      key: "status",
      label: "Status",
      options: ["Valid", "Ends soon", "Expired", "Revoked"],
    },
    {
      key: "authority",
      label: "Authority",
      options: [...new Set(pki.certificates.map((c) => nameOf(c.ca_id)))].sort(),
    },
    { key: "profile", label: "Use", options: PROFILES.map(([, l]) => l) },
    {
      key: "key",
      label: "Key",
      options: [...new Set(pki.certificates.map((c) => algorithmName(c.key_type)))].sort(),
    },
  ];
  const rows: DataTableRow[] = view.rows.map((c) => {
    const st = certStatus(c);
    const more = allNames(c).length - 1;
    return {
      id: c.id,
      // Tinted only where someone must act now: ended, or ending within a week (as on Expiry alerts), not every one
      // of the many that end within 30 days.
      bad: st === "Expired" || (st === "Ends soon" && (daysLeft(c.not_after) ?? 0) <= 7),
      name: (
        <span className="ct-name">
          <a className="ct-link mono" href={href("certificates", c.id)}>
            {mainName(c)}
          </a>
          {more > 0 && <span className="text-muted-foreground small">+{plural(more, "name")}</span>}
        </span>
      ),
      authority: (
        <a className="ct-link" href={href("authorities", c.ca_id)}>
          {nameOf(c.ca_id)}
        </a>
      ),
      use: profileName(c.profile),
      key: <Algo id={c.key_type} />,
      ends: (
        <span className="ct-ends">
          {day(c.not_after)}
          <span className="text-muted-foreground small">
            {st === "Revoked" ? `revoked ${day(c.revoked_at)}` : until(c.not_after)}
          </span>
        </span>
      ),
      status: <Status s={st} />,
    };
  });
  const any = Object.values(f).some((v) => v.length) || q.trim() !== "";
  return (
    <section className="ct-page">
      <Head
        title="Certificates"
        tools={
          <FilterBar filters={filters} onChange={setF}>
            <InputGroup className="h-8 w-72">
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                type="search"
                aria-label="Search certificates"
                placeholder="Name, serial or fingerprint"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </InputGroup>
          </FilterBar>
        }
      >
        <IssueButton pki={pki} onIssue={() => setIssuing(true)} />
      </Head>
      <DataTable
        loading={pki.state === "loading"}
        columns={[
          { key: "name", label: "Name" },
          { key: "authority", label: "Authority" },
          { key: "use", label: "Use", muted: true },
          { key: "key", label: "Key" },
          { key: "ends", label: "Ends" },
          { key: "status", label: "Status" },
        ]}
        rows={rows}
        empty={
          any ? (
            <EmptyState kind="no-results" size="compact" title="No certificate matches">
              Clear the filters or the search to see every certificate.
            </EmptyState>
          ) : (
            <EmptyState size="compact" icon={<Icon name="doc" />} title="No certificates yet">
              Issue one from a certificate request, made where its key lives.
            </EmptyState>
          )
        }
      />
      {pager}
      <IssueDialog open={issuing} onClose={() => setIssuing(false)} say={say} />
    </section>
  );
}

function Pem({ title, pem, file }: { title: string; pem: string; file: string }) {
  return (
    <CodeBlock size="sm" className="ct-pem">
      <CodeBlockHeader>
        <CodeBlockTitle>{title}</CodeBlockTitle>
        <CodeBlockActions>
          <Button variant="ghost" size="sm" onClick={() => save(file, pem)}>
            Download
          </Button>
          <CodeBlockCopyButton value={pem} />
        </CodeBlockActions>
      </CodeBlockHeader>
      <CodeBlockContent>{pem.trim()}</CodeBlockContent>
    </CodeBlock>
  );
}

/** The authorities above something, top first, as a short vertical path. */
function Chain({ path, last }: { path: Authority[]; last?: ReactNode }) {
  return (
    <ol className="ct-chain">
      {[...path].reverse().map((a) => (
        <li key={a.id}>
          <span className="ct-dot" aria-hidden="true" />
          <a className="ct-link" href={href("authorities", a.id)}>
            {a.name}
          </a>
          <span className="text-muted-foreground small">
            {kindName(a)} · {algorithmName(a.algorithm)}
          </span>
        </li>
      ))}
      {last && (
        <li>
          <span className="ct-dot ct-dot-here" aria-hidden="true" />
          {last}
        </li>
      )}
    </ol>
  );
}

function NotFound({ what, tab }: { what: string; tab: string }) {
  return (
    <section className="ct-page">
      <EmptyState
        kind="no-results"
        title={`No such ${what}`}
        action={
          <Button asChild variant="outline">
            <a href={href(tab)}>Back to {tab}</a>
          </Button>
        }
      >
        It may be in another workspace, or the address is mistyped.
      </EmptyState>
    </section>
  );
}

/** While a detail page waits for its data, the shape of a table instead of a "not found". */
const Waiting = () => <DataTable loading columns={[{ key: "a", label: "Loading" }]} rows={[]} />;

function RevokeDialog({ cert, onClose, say }: { cert: Certificate | null; onClose: () => void; say: Say }) {
  const [reason, setReason] = useState("superseded");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!cert) return;
    setBusy(true);
    setError(null);
    revoke(cert.id, reason)
      .then(
        () => {
          say(`${mainName(cert)} is revoked`);
          onClose();
        },
        (err: Error) => setError(err.message),
      )
      .finally(() => setBusy(false));
  };
  if (!cert) return null;
  return (
    <Modal onClose={() => !busy && onClose()}>
      <form className="contents" onSubmit={submit}>
        <ModalHeader icon={<Icon name="alert" />} iconTone="danger">
          <ModalTitle>Revoke {mainName(cert)}?</ModalTitle>
          <ModalDescription>
            It goes on its authority's revocation list, and systems that check the list stop trusting it. This cannot be
            undone.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4 ct-form">
          <Label className="grid gap-1.5">
            Reason
            <Dropdown value={reason} onChange={(v) => setReason(String(v))} aria-label="Reason" className="w-full">
              {REASONS.filter(([id]) => id !== "ca_compromise").map(([id, l]) => (
                <Option key={id} value={id}>
                  {l}
                </Option>
              ))}
            </Dropdown>
          </Label>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="destructive" type="submit" disabled={busy}>
            Revoke certificate
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function CertDetail({ id, say }: { id: string; say: Say }) {
  const pki = useLoaded();
  const [revoking, setRevoking] = useState<Certificate | null>(null);
  if (pki.state === "error") return <Failed error={pki.error} />;
  const c = pki.certificates.find((x) => x.id === id);
  if (!c) return pki.state === "loading" ? <Waiting /> : <NotFound what="certificate" tab="certificates" />;
  const st = certStatus(c);
  const path = chainOf(pki.authorities, c.ca_id);
  const file = mainName(c).replace(/[^a-z0-9.-]+/gi, "_");
  const names: [string, string[] | undefined][] = [
    ["DNS", c.names.dns],
    ["IP", c.names.ip],
    ["Email", c.names.email],
    ["URI", c.names.uri],
  ];
  return (
    <section className="ct-page">
      <Crumbs trail={[["Certificates", href("certificates")], [mainName(c)]]} />
      <Head title={mainName(c)}>
        {can("certificates.manage") && st !== "Revoked" && st !== "Expired" && (
          <Button variant="outline" className="text-(--destructive-text)" onClick={() => setRevoking(c)}>
            Revoke
          </Button>
        )}
        <Button onClick={() => save(`${file}.chain.pem`, c.chain_pem)}>Download with chain</Button>
      </Head>
      <div className="ct-cols">
        <div className="ct-col">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="cd-facts">
            <h2 id="cd-facts" className="ct-card-h">
              Details
            </h2>
            <Facts
              items={[
                {
                  label: "Status",
                  value: (
                    <span className="ct-status">
                      <Status s={st} />
                      <span className="text-muted-foreground small">
                        {st === "Revoked" ? `revoked ${day(c.revoked_at)}` : until(c.not_after)}
                      </span>
                    </span>
                  ),
                },
                { label: "Use", value: profileName(c.profile) },
                { label: "Issued", value: when(c.created_at) },
                { label: "Key", value: <Algo id={c.key_type} /> },
                { label: "Valid from", value: day(c.not_before) },
                {
                  label: "Ends",
                  value: day(c.not_after),
                },
                ...(c.revoked_at
                  ? [
                      {
                        label: "Revoked",
                        value: `${when(c.revoked_at)}, ${reasonName(c.revocation_reason).toLowerCase()}`,
                      },
                    ]
                  : []),
                {
                  label: "Subject",
                  value: <span className="mono">{c.subject}</span>,
                },
                {
                  label: "Serial",
                  value: <span className="mono">{c.serial}</span>,
                },
                {
                  label: "SHA-256",
                  value: (
                    <span className="mono" title={c.fingerprint}>
                      {short(c.fingerprint, 12)}
                    </span>
                  ),
                },
                { label: "Id", value: <span className="mono">{c.id}</span> },
              ]}
            />
          </Card>
          <Pem title="Certificate" pem={c.certificate_pem} file={`${file}.pem`} />
        </div>
        <div className="ct-col">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="cd-names">
            <h2 id="cd-names" className="ct-card-h">
              Names it covers
            </h2>
            <ul className="ct-names">
              {names.flatMap(([k, v]) =>
                (v ?? []).map((n) => (
                  <li key={k + n}>
                    <span className="mono">{n}</span>
                    <span className="text-muted-foreground small">{k}</span>
                  </li>
                )),
              )}
            </ul>
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-labelledby="cd-chain">
            <h2 id="cd-chain" className="ct-card-h">
              Trusted through
            </h2>
            <Chain path={path} last={<span className="mono">{mainName(c)}</span>} />
          </Card>
        </div>
      </div>
      <RevokeDialog cert={revoking} onClose={() => setRevoking(null)} say={say} />
    </section>
  );
}

/** Signs a pasted certificate request with one of the authorities. The private key never leaves where it was made. */
function IssueDialog({ open, onClose, say, ca }: { open: boolean; onClose: () => void; say: Say; ca?: string }) {
  const [pki] = usePki();
  const usable = pki.authorities.filter((a) => canIssue(pki.authorities, a.id));
  const [pick, setPick] = useState(ca ?? "");
  const [profile, setProfile] = useState("server");
  const [days, setDays] = useState("90");
  const [csr, setCsr] = useState("");
  const [names, setNames] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const at = usable.some((x) => x.id === pick) ? pick : (usable[0]?.id ?? "");
  const a = pki.authorities.find((x) => x.id === at);
  const max = Math.min(398, Math.max(1, daysLeft(a?.not_after) ?? 398));
  const n = Number(days);
  const daysProblem = !Number.isInteger(n) || n < 1 || n > max ? `1 to ${max} days` : undefined;
  const problem = csrProblem(csr);
  const close = () => {
    if (busy) return;
    setCsr("");
    setNames([]);
    setError(null);
    onClose();
  };
  const submit = () => {
    setBusy(true);
    setError(null);
    issue(at, {
      csr,
      profile,
      validity_days: n,
      ...(names.length ? { names: { dns: names } } : {}),
    }).then(
      (c) => {
        say(`Issued ${mainName(c)}`);
        setBusy(false);
        close();
        location.hash = href("certificates", c.id);
      },
      (err: Error) => {
        setError(err.message);
        setBusy(false);
      },
    );
  };
  if (!open) return null;
  return (
    <Modal wide onClose={close}>
      <FormSteps
        label="Issue a certificate"
        className="ct-form"
        header={
          <>
            <ModalTitle>Issue a certificate</ModalTitle>
            <ModalDescription>
              Paste a certificate request made where the key lives. Locksmith signs it, and the private key never leaves
              that machine.
            </ModalDescription>
            <DocsLink topic="certificates" />
          </>
        }
        submit="Issue"
        busy={busy}
        disabled={usable.length === 0}
        error={error}
        onSubmit={submit}
        steps={
          usable.length === 0
            ? [
                {
                  name: "Request",
                  body: (
                    <Alert>
                      <AlertDescription>
                        No authority can issue right now. Make one, or turn one on, under Authorities.
                      </AlertDescription>
                    </Alert>
                  ),
                },
              ]
            : [
                {
                  name: "Request",
                  check: () => !problem && !!at,
                  body: (tried) => (
                    <>
                      <div className="ct-row2">
                        <Label className="grid gap-1.5">
                          <span>
                            Authority
                            <RequiredMark />
                          </span>
                          <Dropdown
                            aria-required
                            value={at}
                            onChange={(v) => setPick(String(v))}
                            aria-label="Authority"
                            className="w-full"
                          >
                            {usable.map((x) => (
                              <Option key={x.id} value={x.id}>
                                {x.name}
                              </Option>
                            ))}
                          </Dropdown>
                        </Label>
                        <Label className="grid gap-1.5">
                          <span>
                            Use
                            <RequiredMark />
                          </span>
                          <Dropdown
                            aria-required
                            value={profile}
                            onChange={(v) => setProfile(String(v))}
                            aria-label="Use"
                            className="w-full"
                          >
                            {PROFILES.map(([id, l]) => (
                              <Option key={id} value={id}>
                                {l}
                              </Option>
                            ))}
                          </Dropdown>
                        </Label>
                      </div>
                      {a && (
                        <p className="text-muted-foreground small m-0">
                          Signed with {algorithmName(a.algorithm)}
                          {a.permitted_dns.length > 0 && <> · only names under {a.permitted_dns.join(", ")}</>}
                        </p>
                      )}
                      <Label className="grid gap-1.5">
                        <span>
                          Certificate request
                          <RequiredMark />
                        </span>
                        <Textarea
                          aria-required
                          className="mono ct-csr"
                          value={csr}
                          onChange={(e) => setCsr(e.target.value)}
                          placeholder={"-----BEGIN CERTIFICATE REQUEST-----\n…\n-----END CERTIFICATE REQUEST-----"}
                          aria-invalid={tried && !!problem}
                          rows={5}
                        />
                        {tried && problem && <span className="field-err">{problem}</span>}
                      </Label>
                      <div className="text-muted-foreground small -mt-2 grid gap-1.5">
                        <span>
                          A certificate request (CSR) holds the public key and the names to certify. Make it where the
                          certificate will be used, so the private key never leaves that machine:
                        </span>
                        <CodeBlock size="sm">
                          <CodeBlockContent language="bash">{CSR_COMMAND}</CodeBlockContent>
                          <CodeBlockActions>
                            <CodeBlockCopyButton value={CSR_COMMAND} />
                          </CodeBlockActions>
                        </CodeBlock>
                      </div>
                    </>
                  ),
                },
                {
                  name: "Certificate",
                  check: () => !daysProblem,
                  body: (tried) => (
                    <>
                      <div className="ct-row2">
                        <TagsInput
                          label="Names"
                          value={names}
                          onChange={setNames}
                          mono
                          validate={dnsProblem}
                          placeholder="api.acme.example"
                          help="Leave empty to use the names the request asks for."
                        />
                        <Label className="grid gap-1.5 content-start">
                          <span>
                            Valid for (days)
                            <RequiredMark />
                          </span>
                          <Input
                            aria-required
                            inputMode="numeric"
                            value={days}
                            onChange={(e) => setDays(e.target.value)}
                            aria-invalid={tried && !!daysProblem}
                          />
                          <span className={tried && daysProblem ? "field-err" : "text-muted-foreground small"}>
                            {tried && daysProblem ? daysProblem : `90 is usual; at most ${max}.`}
                          </span>
                        </Label>
                      </div>
                    </>
                  ),
                },
              ]
        }
      />
    </Modal>
  );
}

function Certificates({ sub, say }: PageProps) {
  return sub ? <CertDetail key={sub} id={decodeURIComponent(sub)} say={say} /> : <CertList say={say} />;
}

// Authorities: the tree, a new authority, and one authority.

function AuthList({ say }: { say: Say }) {
  const pki = useLoaded();
  const [making, setMaking] = useState(false);
  if (pki.state === "error") return <Failed error={pki.error} />;
  const count = (id: string) =>
    pki.certificates.filter((c) => c.ca_id === id && ["Valid", "Ends soon"].includes(certStatus(c))).length;
  const rows: DataTableRow[] = tree(pki.authorities).map(({ a, depth }) => {
    const st = authorityStatus(a);
    return {
      id: a.id,
      bad: st === "Waiting for certificate",
      name: (
        <span className="tree-name" style={{ paddingLeft: depth * 22 }}>
          {depth > 0 && <span className="elbow" aria-hidden="true" />}
          <a className="ct-link" href={href("authorities", a.id)}>
            {a.name}
          </a>
        </span>
      ),
      kind: kindName(a),
      algorithm: <Algo id={a.algorithm} />,
      names: a.permitted_dns.length ? (
        <span className="mono small">{a.permitted_dns.join(", ")}</span>
      ) : (
        <span className="text-muted-foreground small">{a.parent_id ? "As its parent allows" : "Any"}</span>
      ),
      issued: count(a.id),
      ends: a.not_after ? (
        <span className="ct-ends">
          {day(a.not_after)}
          <span className="text-muted-foreground small">{until(a.not_after)}</span>
        </span>
      ) : (
        <span className="text-muted-foreground">—</span>
      ),
      status: <Status s={st} />,
    };
  });
  return (
    <section className="ct-page">
      <Head title="Authorities">
        {can("certificates.manage") && (
          <Button onClick={() => setMaking(true)} disabled={pki.state !== "ready"}>
            New authority
          </Button>
        )}
      </Head>
      <DataTable
        loading={pki.state === "loading"}
        columns={[
          { key: "name", label: "Name" },
          { key: "kind", label: "Kind", muted: true },
          { key: "algorithm", label: "Signs with" },
          { key: "names", label: "May issue for" },
          { key: "issued", label: "In use", num: true },
          { key: "ends", label: "Ends" },
          { key: "status", label: "Status" },
        ]}
        rows={rows}
        empty={
          <EmptyState size="compact" icon={<Icon name="shield" />} title="No authorities yet">
            Make a root first. It signs the intermediates that issue your certificates.
          </EmptyState>
        }
      />
      <AuthorityDialog open={making} onClose={() => setMaking(false)} say={say} />
    </section>
  );
}

/** Makes a root, or an intermediate signed by one of the authorities that may sign one. */
function AuthorityDialog({
  open,
  onClose,
  say,
  parent,
}: {
  open: boolean;
  onClose: () => void;
  say: Say;
  parent?: string;
}) {
  const [pki] = usePki();
  const parents = pki.authorities.filter((a) => canSignIntermediate(pki.authorities, a.id));
  const [kind, setKind] = useState<"root" | "intermediate">(parent || parents.length ? "intermediate" : "root");
  const [under, setUnder] = useState(parent ?? "");
  const [name, setName] = useState("");
  const [cn, setCn] = useState("");
  const [org, setOrg] = useState("");
  const [country, setCountry] = useState("");
  const [algorithm, setAlgorithm] = useState("ml-dsa-65");
  const [years, setYears] = useState("");
  const [pathLen, setPathLen] = useState("");
  const [permitted, setPermitted] = useState<string[]>([]);
  const [excluded, setExcluded] = useState<string[]>([]);
  const [crl, setCrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const root = kind === "root";
  const at = parents.some((x) => x.id === under) ? under : (parents[0]?.id ?? "");
  const p = pki.authorities.find((a) => a.id === at);
  const defYears = root ? 10 : 5;
  const maxYears = root ? 25 : 10;
  const y = years.trim() === "" ? defYears : Number(years);
  const yProblem = !Number.isInteger(y) || y < 1 || y > maxYears ? `1 to ${maxYears} years` : undefined;
  const pl = pathLen.trim() === "" ? undefined : Number(pathLen);
  const plProblem = pl !== undefined && (!Number.isInteger(pl) || pl < 0 || pl > 10) ? "0 to 10" : undefined;
  const nameProblem = !name.trim() ? "Give it a name" : name.length > 100 ? "At most 100 characters" : undefined;
  const cProblem = country && !/^[A-Za-z]{2}$/.test(country) ? "Two letters, such as IL" : undefined;
  const close = () => {
    if (busy) return;
    setName("");
    setCn("");
    setError(null);
    onClose();
  };
  const submit = () => {
    setBusy(true);
    setError(null);
    createAuthority({
      name: name.trim(),
      subject: {
        common_name: cn.trim() || name.trim(),
        ...(org.trim() ? { organization: org.trim() } : {}),
        ...(country ? { country: country.toUpperCase() } : {}),
      },
      algorithm,
      ...(root ? {} : { parent_id: at }),
      validity_days: y * 365,
      ...(pl !== undefined ? { path_len: pl } : {}),
      ...(permitted.length ? { permitted_dns: permitted } : {}),
      ...(excluded.length ? { excluded_dns: excluded } : {}),
      ...(crl.trim() ? { crl_url: crl.trim() } : {}),
    }).then(
      (a) => {
        say(`${a.name} is ready to sign`);
        setBusy(false);
        close();
        location.hash = href("authorities", a.id);
      },
      (err: Error) => {
        setError(err.message);
        setBusy(false);
      },
    );
  };
  const algo = ALGORITHMS.find(([id]) => id === algorithm);
  if (!open) return null;
  return (
    <Modal wide onClose={close}>
      <FormSteps
        label="New authority"
        className="ct-form"
        header={
          <>
            <ModalTitle>New authority</ModalTitle>
            <ModalDescription>
              Locksmith makes its key and keeps it wrapped. Only the gateway can unwrap it, to sign, and nobody can
              export it.
            </ModalDescription>
            <DocsLink topic="certificates" />
          </>
        }
        submit={root ? "Make root" : "Make intermediate"}
        busy={busy}
        error={error}
        onSubmit={submit}
        steps={[
          {
            name: "Identity",
            check: () => !nameProblem && !cProblem && (root || !!at),
            body: (tried) => (
              <>
                <ToggleGroup
                  type="single"
                  variant="outline"
                  value={kind}
                  onValueChange={(v) => v && setKind(v as "root" | "intermediate")}
                  aria-label="Kind"
                  className="ct-kind"
                >
                  <ToggleGroupItem value="root">Root</ToggleGroupItem>
                  <ToggleGroupItem value="intermediate" disabled={parents.length === 0}>
                    Intermediate
                  </ToggleGroupItem>
                </ToggleGroup>
                <p className="text-muted-foreground small m-0">
                  {root
                    ? "A root is the top of a hierarchy. Your systems trust it, and it signs intermediates. Keep it for that alone."
                    : "An intermediate is signed by an authority above it, and issues certificates. Use one per environment or purpose."}
                </p>
                {!root && (
                  <Label className="grid gap-1.5">
                    <span>
                      Signed by
                      <RequiredMark />
                    </span>
                    <Dropdown
                      aria-required
                      value={at}
                      onChange={(v) => setUnder(String(v))}
                      aria-label="Signed by"
                      className="w-full"
                    >
                      {parents.map((x) => (
                        <Option key={x.id} value={x.id}>
                          {x.name}
                        </Option>
                      ))}
                    </Dropdown>
                  </Label>
                )}
                <div className="ct-row2">
                  <Label className="grid gap-1.5 content-start">
                    <span>
                      Name
                      <RequiredMark />
                    </span>
                    <Input
                      aria-required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={root ? "Acme Root" : "Production TLS"}
                      aria-invalid={tried && !!nameProblem}
                    />
                    {tried && nameProblem && <span className="field-err">{nameProblem}</span>}
                  </Label>
                  <Label className="grid gap-1.5 content-start">
                    Common name
                    <Input
                      value={cn}
                      onChange={(e) => setCn(e.target.value)}
                      placeholder={name || "Same as the name"}
                    />
                  </Label>
                  <Label className="grid gap-1.5 content-start">
                    Organization
                    <Input value={org} onChange={(e) => setOrg(e.target.value)} placeholder="Acme Ltd" />
                  </Label>
                  <Label className="grid gap-1.5 content-start">
                    Country
                    <Input
                      value={country}
                      maxLength={2}
                      onChange={(e) => setCountry(e.target.value)}
                      placeholder="IL"
                      aria-invalid={tried && !!cProblem}
                    />
                    {tried && cProblem && <span className="field-err">{cProblem}</span>}
                  </Label>
                </div>
              </>
            ),
          },
          {
            name: "Key and validity",
            check: () => !yProblem && !plProblem,
            body: (tried) => (
              <>
                <Label className="grid gap-1.5">
                  Signs with
                  <Dropdown
                    value={algorithm}
                    onChange={(v) => setAlgorithm(String(v))}
                    aria-label="Signs with"
                    className="w-full"
                  >
                    {ALGORITHMS.map(([id, l]) => (
                      <Option key={id} value={id}>
                        {l}
                      </Option>
                    ))}
                  </Dropdown>
                  <span className={algorithm === "ecdsa-p256" ? "ct-warn small" : "text-muted-foreground small"}>
                    {algo?.[2]}
                  </span>
                </Label>
                <div className="ct-row2">
                  <Label className="grid gap-1.5 content-start">
                    Valid for (years)
                    <Input
                      inputMode="numeric"
                      value={years}
                      placeholder={String(defYears)}
                      onChange={(e) => setYears(e.target.value)}
                      aria-invalid={tried && !!yProblem}
                    />
                    <span className={tried && yProblem ? "field-err" : "text-muted-foreground small"}>
                      {tried && yProblem
                        ? yProblem
                        : root
                          ? "Default 10, at most 25."
                          : `Default 5. Never past ${p ? day(p.not_after) : "its parent's end"}.`}
                    </span>
                  </Label>
                  <Label className="grid gap-1.5 content-start">
                    Intermediates below it
                    <Input
                      inputMode="numeric"
                      value={pathLen}
                      placeholder={root ? "No limit" : "0"}
                      onChange={(e) => setPathLen(e.target.value)}
                      aria-invalid={tried && !!plProblem}
                    />
                    <span className={tried && plProblem ? "field-err" : "text-muted-foreground small"}>
                      {tried && plProblem ? plProblem : "How many levels may follow it."}
                    </span>
                  </Label>
                </div>
                <Label className="grid gap-1.5">
                  Revocation list address
                  <Input
                    value={crl}
                    onChange={(e) => setCrl(e.target.value)}
                    placeholder="https://pki.acme.example/crl/production.crl"
                  />
                  <span className="text-muted-foreground small">
                    Written into what it signs, so systems know where to check.
                  </span>
                </Label>
              </>
            ),
          },
          {
            name: "Name limits",
            body: (
              <div className="ct-row2">
                <TagsInput
                  label="Only these names"
                  value={permitted}
                  onChange={setPermitted}
                  mono
                  validate={dnsProblem}
                  placeholder="acme.example"
                  help="It issues only for these and the names under them."
                />
                <TagsInput
                  label="Never these names"
                  value={excluded}
                  onChange={setExcluded}
                  mono
                  validate={dnsProblem}
                  placeholder="admin.acme.example"
                  help="Refused even when allowed above."
                />
              </div>
            ),
          },
        ]}
      />
    </Modal>
  );
}

function DisableDialog({ a, onClose, say }: { a: Authority | null; onClose: () => void; say: Say }) {
  const [reason, setReason] = useState("cessation_of_operation");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const root = !a?.parent_id;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!a) return;
    setBusy(true);
    setError(null);
    disable(a.id, root ? undefined : reason)
      .then(
        () => {
          say(`${a.name} is turned off`);
          onClose();
        },
        (err: Error) => setError(err.message),
      )
      .finally(() => setBusy(false));
  };
  if (!a) return null;
  return (
    <Modal onClose={() => !busy && onClose()}>
      <form className="contents" onSubmit={submit}>
        <ModalHeader icon={<Icon name="alert" />} iconTone="danger">
          <ModalTitle>Turn off {a.name}?</ModalTitle>
          <ModalDescription>
            {root
              ? "It signs nothing more, and neither does anything under it. Certificates already issued stay valid until they end or are revoked."
              : "It signs nothing more, and goes on its parent's revocation list at once, so systems stop trusting what it issued. This cannot be undone."}
          </ModalDescription>
        </ModalHeader>
        {(!root || error) && (
          <ModalBody className="grid content-start gap-4 ct-form">
            {!root && (
              <Label className="grid gap-1.5">
                Reason
                <Dropdown value={reason} onChange={(v) => setReason(String(v))} aria-label="Reason" className="w-full">
                  {REASONS.filter(([id]) => id !== "unspecified").map(([id, l]) => (
                    <Option key={id} value={id}>
                      {l}
                    </Option>
                  ))}
                </Dropdown>
              </Label>
            )}
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
          </ModalBody>
        )}
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="destructive" type="submit" disabled={busy}>
            Turn off authority
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function AuthDetail({ id, say }: { id: string; say: Say }) {
  const pki = useLoaded();
  const [off, setOff] = useState<Authority | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [making, setMaking] = useState(false);
  if (pki.state === "error") return <Failed error={pki.error} />;
  const a = pki.authorities.find((x) => x.id === id);
  if (!a) return pki.state === "loading" ? <Waiting /> : <NotFound what="authority" tab="authorities" />;
  const st = authorityStatus(a);
  const manages = can("certificates.manage");
  const path = chainOf(pki.authorities, a.id);
  const children = pki.authorities.filter((x) => x.parent_id === a.id);
  const inUse = pki.certificates.filter(
    (c) => c.ca_id === a.id && ["Valid", "Ends soon"].includes(certStatus(c)),
  ).length;
  const chainPem = path.map((x) => x.certificate_pem ?? "").join("");
  const file = a.name.replace(/[^a-z0-9.-]+/gi, "_");
  const below =
    a.path_len === null || a.path_len === undefined
      ? "No limit"
      : a.path_len === 0
        ? "None, it issues certificates only"
        : String(a.path_len);
  return (
    <section className="ct-page">
      <Crumbs trail={[["Authorities", href("authorities")], [a.name]]} />
      <Head title={a.name}>
        {manages && st === "Active" && (
          <Button variant="outline" className="text-(--destructive-text)" onClick={() => setOff(a)}>
            Turn off
          </Button>
        )}
        {manages && canSignIntermediate(pki.authorities, a.id) && (
          <Button variant="outline" onClick={() => setMaking(true)}>
            New intermediate
          </Button>
        )}
        {manages && canIssue(pki.authorities, a.id) && (
          <Button onClick={() => setIssuing(true)}>Issue certificate</Button>
        )}
      </Head>
      {a.status === "pending" && (
        <Alert className="mb-4">
          <AlertDescription>
            Send the request below to whoever runs your outside root. When they send back its certificate, add it on the
            Outside roots page and this authority starts signing.
          </AlertDescription>
        </Alert>
      )}
      <div className="ct-cols">
        <div className="ct-col">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="ad-facts">
            <h2 id="ad-facts" className="ct-card-h">
              Details
            </h2>
            <Facts
              items={[
                {
                  label: "Status",
                  value: (
                    <span className="ct-status">
                      <Status s={st} />
                      {a.not_after && st === "Active" && (
                        <span className="text-muted-foreground small">ends {until(a.not_after)}</span>
                      )}
                    </span>
                  ),
                },
                { label: "Kind", value: kindName(a) },
                { label: "Made", value: when(a.created_at) },
                { label: "Signs with", value: <Algo id={a.algorithm} /> },
                {
                  label: "Subject",
                  value: <span className="mono">{a.subject}</span>,
                },
                { label: "Valid from", value: day(a.not_before) },
                {
                  label: "Ends",
                  value: a.not_after ? day(a.not_after) : "When its certificate arrives",
                },
                { label: "Intermediates below", value: below },
                ...(a.revoked_at
                  ? [
                      {
                        label: "Revoked",
                        value: `${when(a.revoked_at)}, ${reasonName(a.revocation_reason).toLowerCase()}`,
                      },
                    ]
                  : []),
                ...(a.fingerprint
                  ? [
                      {
                        label: "SHA-256",
                        value: (
                          <span className="mono" title={a.fingerprint}>
                            {short(a.fingerprint, 12)}
                          </span>
                        ),
                      },
                    ]
                  : []),
                { label: "Id", value: <span className="mono">{a.id}</span> },
              ]}
            />
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-labelledby="ad-names">
            <h2 id="ad-names" className="ct-card-h">
              Names it may issue for
            </h2>
            <Facts
              items={[
                {
                  label: "Only",
                  value: a.permitted_dns.length ? (
                    <span className="mono">{a.permitted_dns.join(", ")}</span>
                  ) : a.parent_id ? (
                    "Whatever its parent allows"
                  ) : (
                    "Any name"
                  ),
                },
                {
                  label: "Never",
                  value: a.excluded_dns.length ? <span className="mono">{a.excluded_dns.join(", ")}</span> : "—",
                },
              ]}
            />
          </Card>
          {a.request_pem && (
            <Pem title="Certificate request for the outside root" pem={a.request_pem} file={`${file}.csr.pem`} />
          )}
          {a.certificate_pem && <Pem title="Its certificate" pem={a.certificate_pem} file={`${file}.pem`} />}
        </div>
        <div className="ct-col">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="ad-chain">
            <h2 id="ad-chain" className="ct-card-h">
              Place in the hierarchy
            </h2>
            <Chain
              path={path.slice(1)}
              last={
                <>
                  <strong>{a.name}</strong>
                  <span className="text-muted-foreground small">
                    {plural(children.length, "intermediate")} below · {plural(inUse, "certificate")} in use
                  </span>
                  {children.length > 0 && (
                    <ul className="ct-below" aria-label={`Intermediates below ${a.name}`}>
                      {children.map((x) => (
                        <li key={x.id}>
                          <span className="elbow" aria-hidden="true" />
                          <a className="ct-link" href={href("authorities", x.id)}>
                            {x.name}
                          </a>
                          <Status s={authorityStatus(x)} />
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              }
            />
            {a.certificate_pem && (
              <Button
                variant="outline"
                size="sm"
                className="ct-gap"
                onClick={() => save(`${file}.chain.pem`, chainPem)}
              >
                Download chain
              </Button>
            )}
          </Card>
          <Card variant="panel" className="panel block" role="region" aria-labelledby="ad-crl">
            <h2 id="ad-crl" className="ct-card-h">
              Revocation list
            </h2>
            <p className="text-muted-foreground small m-0">
              Signed again before it runs out, and at once when something it signed is revoked. Publish it where your
              systems check.
            </p>
            <Facts
              className="ct-gap"
              items={[
                {
                  label: "Systems check",
                  value: a.crl_url ? <span className="mono">{a.crl_url}</span> : "No address set",
                },
                {
                  label: "Read it from",
                  value: <span className="mono">GET /v1/pki/authorities/{a.id}/crl</span>,
                },
              ]}
            />
          </Card>
        </div>
      </div>
      <DisableDialog a={off} onClose={() => setOff(null)} say={say} />
      <IssueDialog open={issuing} onClose={() => setIssuing(false)} say={say} ca={a.id} />
      <AuthorityDialog open={making} onClose={() => setMaking(false)} say={say} parent={a.id} />
    </section>
  );
}

function Authorities({ sub, say }: PageProps) {
  return sub ? <AuthDetail key={sub} id={decodeURIComponent(sub)} say={say} /> : <AuthList say={say} />;
}

export const pages: Pages = {
  "certs/overview": Overview,
  "certs/certificates": Certificates,
  "certs/authorities": Authorities,
};
