// Certificates product: your own certificate authorities. Overview, the certificates they
// issued, and the authorities themselves. Reads and writes the control plane's `/v1/pki` when the console is connected
// to one, and sample rows otherwise (./certs-data). Expiry alerts (Team) and outside roots (Enterprise) are paid pages.
import "../settings.css";
import "./kms.css";
import "./certs.css";
import { Head, Icon, plural, type PageProps, type Pages } from "../kit";
import { Algo, Failed, HBars, NEED, Status, axis, day, href, one, type Say, until, useLoaded } from "./certs/parts";
import { useState } from "react";
import {
  PROFILES,
  algorithmName,
  allNames,
  certStatus,
  daysLeft,
  filterCerts,
  mainName,
  profileName,
  summary,
} from "./certs-data";
import { IssueButton, IssueDialog } from "./certs/IssueDialog";
import { Stat } from "@locksmith-hq/ui/stat";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { can } from "../permissions";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@locksmith-hq/ui/chart";
import { Bar, BarChart, CartesianGrid, Cell, XAxis, YAxis } from "recharts";
import { FilterBar, type Filter, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { usePaging } from "./kms-parts";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Search } from "lucide-react";
import { CertDetail } from "./certs/CertDetail";
import { Authorities } from "./certs/Authorities";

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

function Certificates({ sub, say }: PageProps) {
  return sub ? <CertDetail key={sub} id={decodeURIComponent(sub)} say={say} /> : <CertList say={say} />;
}

export const pages: Pages = {
  "certs/overview": Overview,
  "certs/certificates": Certificates,
  "certs/authorities": Authorities,
};
