// One certificate, and revoking it.
import {
  REASONS,
  certStatus,
  chainOf,
  mainName,
  profileName,
  reasonName,
  revoke,
  save,
  type Certificate,
} from "../certs-data";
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
  short,
  type Say,
  until,
  useLoaded,
  when,
} from "./parts";
import { type FormEvent, useState } from "react";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { Crumbs, Head, Icon } from "../../kit";
import { Label } from "@locksmith-hq/ui/label";
import { Dropdown, Option } from "../../../Dropdown";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { can } from "../../permissions";
import { Card } from "@locksmith-hq/ui/card";
import { Facts } from "@locksmith-hq/ui/facts";

/** Confirms stopping a certificate or an authority for good, with the reason its revocation list gives when it has one. */
export function StopDialog({
  title,
  about,
  action,
  reasons,
  first,
  run,
  done,
  onClose,
  say,
}: {
  title: string;
  about: string;
  action: string;
  /** Left out when no list records the stop: then no reason is asked. */
  reasons?: typeof REASONS;
  /** The reason picked at first. */
  first: string;
  run: (reason: string) => Promise<unknown>;
  /** What the toast says once it is done. */
  done: string;
  onClose: () => void;
  say: Say;
}) {
  const [reason, setReason] = useState(first);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    run(reason)
      .then(
        () => {
          say(done);
          onClose();
        },
        (err: Error) => setError(err.message),
      )
      .finally(() => setBusy(false));
  };
  return (
    <Modal onClose={() => !busy && onClose()}>
      <form className="contents" onSubmit={submit}>
        <ModalHeader icon={<Icon name="alert" />} iconTone="danger">
          <ModalTitle>{title}</ModalTitle>
          <ModalDescription>{about}</ModalDescription>
        </ModalHeader>
        {(reasons || error) && (
          <ModalBody className="grid content-start gap-4 ct-form">
            {reasons && (
              <Label className="grid gap-1.5">
                Reason
                <Dropdown value={reason} onChange={(v) => setReason(String(v))} aria-label="Reason" className="w-full">
                  {reasons.map(([id, l]) => (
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
            {action}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function RevokeDialog({ cert, onClose, say }: { cert: Certificate | null; onClose: () => void; say: Say }) {
  if (!cert) return null;
  return (
    <StopDialog
      title={`Revoke ${mainName(cert)}?`}
      about="It goes on its authority's revocation list, and systems that check the list stop trusting it. This cannot be undone."
      action="Revoke certificate"
      reasons={REASONS.filter(([id]) => id !== "ca_compromise")}
      first="superseded"
      run={(reason) => revoke(cert.id, reason)}
      done={`${mainName(cert)} is revoked`}
      onClose={onClose}
      say={say}
    />
  );
}

export function CertDetail({ id, say }: { id: string; say: Say }) {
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
