// The parts the certificates pages share.
import { NOW, days, inTime, type PageProps } from "../../kit";
import { localDate, localDateTime } from "../../time";
import {
  algorithmName,
  load,
  save,
  secs,
  type Authority,
  type AuthorityStatus,
  type CertStatus,
  usePki,
} from "../certs-data";
import { Pill } from "@locksmith-hq/ui/pill";
import { type ReactNode, useEffect } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockTitle,
} from "@locksmith-hq/ui/code-block";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { DataTable } from "@locksmith-hq/ui/data-table";

/** Makes a new key and a request for it; the key stays in the folder it runs in. */
export const CSR_COMMAND = `openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\
  -keyout server.key -out server.csr -subj "/CN=api.acme.example" \\
  -addext "subjectAltName=DNS:api.acme.example"`;

export type Say = PageProps["say"];
/** How many of the certificates that end soon the overview lists by name. */
export const NEED = 5;
export const href = (tab: string, id?: string) => `#/app/certs/${tab}${id ? `/${encodeURIComponent(id)}` : ""}`;
export const day = (iso: string | null | undefined) => (iso ? localDate(iso) : "—");
/** Date and time in the zone the viewer chose (their browser's by default), labelled with the zone. */
export const when = (iso: string | null | undefined) => (iso ? localDateTime(iso, { zone: true }) : "—");
/** "in 12d", "ended 3d ago". */
export const until = (iso: string | null | undefined) => {
  const t = secs(iso);
  if (t === null) return "";
  return t > NOW ? inTime(t) : `ended ${days(Math.max(0, Math.floor((NOW - t) / 86400)))} ago`;
};
/** "A1:B2:C3:…", the first bytes of a fingerprint, as people compare them. */
export const short = (hex: string, bytes = 8) =>
  (hex.match(/../g) ?? []).slice(0, bytes).join(":").toUpperCase() + (hex.length > bytes * 2 ? ":…" : "");
export const kindName = (a: Authority) =>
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
export const Status = ({ s }: { s: CertStatus | AuthorityStatus }) => <Pill tone={TONE[s]}>{s}</Pill>;

/** An algorithm or key, by the name people know it by. */
export function Algo({ id }: { id: string }) {
  return <span className="mono">{algorithmName(id)}</span>;
}

/** Reads the data once when a page opens (connected); the pages say so while it loads or when it failed. */
export function useLoaded() {
  const [pki] = usePki();
  useEffect(() => {
    void load();
  }, []);
  return pki;
}
export function Failed({ error }: { error?: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription>
        Certificates could not be read: {error ?? "the API did not answer"}. Reload to try again.
      </AlertDescription>
    </Alert>
  );
}

// Overview: counts, what needs someone (first, so it is seen without scrolling), what ends when, which keys are in use.

export const one = (label: string): ChartConfig => ({
  count: { label, color: "var(--chart-1)" },
});
export const axis = { tickLine: false, axisLine: false, fontSize: 12 } as const;

export function HBars({
  rows,
  label,
  empty,
}: {
  rows: { name: string; count: number }[];
  label: string;
  empty: string;
}) {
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

export function Pem({ title, pem, file }: { title: string; pem: string; file: string }) {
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
export function Chain({ path, last }: { path: Authority[]; last?: ReactNode }) {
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

export function NotFound({ what, tab }: { what: string; tab: string }) {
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
export const Waiting = () => <DataTable loading columns={[{ key: "a", label: "Loading" }]} rows={[]} />;
