// Certificate authorities.
import {
  Algo,
  Chain,
  Failed,
  NotFound,
  Pem,
  Status,
  Waiting,
  day,
  href,
  kindName,
  short,
  type Say,
  until,
  useLoaded,
  when,
} from "./parts";
import { useState } from "react";
import {
  ALGORITHMS,
  REASONS,
  authorityStatus,
  canIssue,
  canSignIntermediate,
  certStatus,
  chainOf,
  createAuthority,
  disable,
  dnsProblem,
  reasonName,
  save,
  tree,
  type Authority,
  usePki,
} from "../certs-data";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Crumbs, Head, Icon, plural, type PageProps } from "../../kit";
import { can } from "../../permissions";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Modal, ModalDescription, ModalTitle } from "../../Modal";
import { FormSteps } from "../../FormSteps";
import { DocsLink } from "../../docs";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Dropdown, Option } from "../../../Dropdown";
import { Input } from "@locksmith-hq/ui/input";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { StopDialog } from "./CertDetail";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { Facts } from "@locksmith-hq/ui/facts";
import { IssueDialog } from "./IssueDialog";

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
              Locksmith makes its key and keeps it wrapped. Only Locksmith can unwrap it, to sign, and nobody can export
              it.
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
  if (!a) return null;
  const root = !a.parent_id;
  return (
    <StopDialog
      title={`Turn off ${a.name}?`}
      about={
        root
          ? "It signs nothing more, and neither does anything under it. Certificates already issued stay valid until they end or are revoked."
          : "It signs nothing more, and goes on its parent's revocation list at once, so systems stop trusting what it issued. This cannot be undone."
      }
      action="Turn off authority"
      reasons={root ? undefined : REASONS.filter(([id]) => id !== "unspecified")}
      first="cessation_of_operation"
      run={(reason) => disable(a.id, root ? undefined : reason)}
      done={`${a.name} is turned off`}
      onClose={onClose}
      say={say}
    />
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

export function Authorities({ sub, say }: PageProps) {
  return sub ? <AuthDetail key={sub} id={decodeURIComponent(sub)} say={say} /> : <AuthList say={say} />;
}
