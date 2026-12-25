// Security > Scanning: one finding. Where the key is, what to do about it, and closing it with a reason.
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { Field, FieldContent, FieldDescription, FieldError, FieldLabel, FieldTitle } from "@locksmith-hq/ui/field";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { Skeleton } from "@locksmith-hq/ui/skeleton";
import type { ScanFinding } from "@locksmith/control-plane-client";
import { Fragment, useEffect, useState } from "react";
import { Crumbs, Head, When, plural } from "../kit";
import { emailOfUser } from "../live";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { can } from "../permissions";
import {
  REASONS,
  call,
  confidenceOf,
  lineUrl,
  reasonLabel,
  ruleName,
  secretHref,
  secs,
  stateLabel,
  storedAs,
  type FindingState,
  type Reason,
} from "./security-data";

export const FINDINGS = "#/app/scan/findings";
export const findingHref = (id: string) => `${FINDINGS}/${encodeURIComponent(id)}`;

/** A path that may wrap after each slash, never inside a file name or a line number. */
export const Path = ({ p }: { p: string }) => (
  <>
    {p.split("/").map((part, i, all) => (
      <Fragment key={i}>
        {part}
        {i < all.length - 1 && (
          <>
            /<wbr />
          </>
        )}
      </Fragment>
    ))}
  </>
);

export const Sure = ({ level }: { level: string }) => (
  <span className="sure" data-level={level}>
    {confidenceOf(level).label}
  </span>
);

/** Which stored secret a finding is: one in use matters most, so it stands out. */
export const Stored = ({ finding }: { finding: ScanFinding }) => {
  const as = storedAs(finding);
  return as ? (
    <div className="stored" data-old={as.inUse ? undefined : ""}>
      {as.text}
    </div>
  ) : null;
};

/** What to do about a key, by which stored secret it is. */
function steps(f: ScanFinding): string[] {
  const off =
    "Turn this one off there. Deleting the line is not enough: everyone with the repository still has it in the history.";
  if (f.stored === "current")
    return ["Create a new key where this one was issued, and save it as a new version of the secret.", off];
  if (f.stored === "old")
    return [
      "A newer value is stored already. Check where this one was issued that it is off: everyone with the repository " +
        "still has it in the history.",
    ];
  return ["Create a new key where this one was issued, and save it in Locksmith.", off];
}

type Closed = Exclude<FindingState, "open">;
/** Who closed a finding. A user who left the workspace is not in the member list. */
const decider = (id: string) => emailOfUser(id) ?? (id.startsWith("usr_") ? "Former user" : id);

const CLOSING: Record<Closed, { title: string; about: string }> = {
  resolved: {
    title: "Mark as resolved",
    about: "The key does not work any more. It stays in the repository's history.",
  },
  not_a_secret: { title: "Mark as not a secret", about: "Scans keep finding it, and no longer fail because of it." },
};

function CloseFinding({
  finding,
  to,
  onClose,
  onDone,
}: {
  finding: ScanFinding;
  to: Closed;
  onClose: () => void;
  onDone: (f: ScanFinding) => void;
}) {
  const [reason, setReason] = useState<Reason>(REASONS[to][0]![0]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { title, about } = CLOSING[to];
  return (
    <Modal onClose={onClose}>
      <form
        className="contents"
        aria-label={title}
        onSubmit={(e) => {
          e.preventDefault();
          setBusy(true);
          call((r) => r.decideScanFinding(finding.id, { state: to, reason })).then(onDone, (x: unknown) => {
            setError(x instanceof Error ? x.message : String(x));
            setBusy(false);
          });
        }}
      >
        <ModalHeader>
          <ModalTitle>{title}</ModalTitle>
          <ModalDescription>{about}</ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-3">
          <RadioGroup value={reason} onValueChange={(v) => setReason(v as Reason)} aria-label="Reason">
            {REASONS[to].map(([id, label, why]) => (
              <FieldLabel key={id} htmlFor={`close-${id}`}>
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldTitle>{label}</FieldTitle>
                    <FieldDescription>{why}</FieldDescription>
                  </FieldContent>
                  <RadioGroupItem value={id} id={`close-${id}`} />
                </Field>
              </FieldLabel>
            ))}
          </RadioGroup>
          {error && <FieldError>{error}</FieldError>}
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button variant="outline" type="button">
              Cancel
            </Button>
          </ModalClose>
          <Button type="submit" disabled={busy}>
            {title}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function FindingView({ id, say }: { id: string; say: (note: string) => void }) {
  const [f, setF] = useState<ScanFinding | null>();
  const [closing, setClosing] = useState<Closed | null>(null);
  const [tries, setTries] = useState(0);
  const [missing, setMissing] = useState(false);
  useEffect(() => {
    let on = true;
    call((r) => r.getScanFinding(id)).then(
      (x) => on && setF(x),
      (e: { status?: number }) => {
        if (!on) return;
        setMissing(e.status === 404);
        setF(null);
      },
    );
    return () => {
      on = false;
    };
  }, [id, tries]);

  if (!f)
    return (
      <section>
        <Crumbs trail={[["Findings", FINDINGS], [f === null && missing ? "Not found" : "Finding"]]} />
        {f === undefined ? (
          <Skeleton className="h-64 w-full" role="status" aria-label="Loading" />
        ) : missing ? (
          <EmptyState
            title="No such finding"
            action={
              <Button asChild variant="outline">
                <a href={FINDINGS}>Back to findings</a>
              </Button>
            }
          >
            Its repository may have been removed.
          </EmptyState>
        ) : (
          <EmptyState
            kind="error"
            title="The finding could not be read"
            action={
              <Button variant="outline" onClick={() => setTries((n) => n + 1)}>
                Try again
              </Button>
            }
          />
        )}
      </section>
    );

  const name = ruleName(f.rule);
  const sure = confidenceOf(f.confidence);
  const open = f.state === "open";
  const reopen = () =>
    call((r) => r.decideScanFinding(f.id, { state: "open" })).then(
      (x) => {
        setF(x);
        say("Finding reopened");
      },
      (e: unknown) => say(e instanceof Error ? e.message : String(e)),
    );
  return (
    <section>
      <Crumbs trail={[["Findings", FINDINGS], [name]]} />
      <Head title={name}>
        {can("scanning.manage") &&
          (open ? (
            <>
              <Button variant="outline" type="button" aria-haspopup="dialog" onClick={() => setClosing("not_a_secret")}>
                Not a secret
              </Button>
              <Button type="button" aria-haspopup="dialog" onClick={() => setClosing("resolved")}>
                Mark as resolved
              </Button>
            </>
          ) : (
            <Button variant="outline" type="button" onClick={() => void reopen()}>
              Reopen
            </Button>
          ))}
      </Head>
      <div className="detail-cols sc-cols">
        <Card variant="panel" className="panel block" role="region" aria-labelledby="fd-where">
          <h2 id="fd-where">Where it is</h2>
          <Facts
            items={[
              { label: "Repository", value: f.source },
              ...(f.stored
                ? [
                    {
                      label: "Stored secret",
                      value: (
                        <>
                          <Stored finding={f} />
                          {f.matches.map((m) => (
                            <div key={m.secret_id} className="small">
                              <a className="ls-link" href={secretHref(m)}>
                                {m.project} / {m.environment} / <span className="mono">{m.name}</span>
                              </a>{" "}
                              <span className="text-muted-foreground">
                                {m.current ? "current version" : `version ${m.version}, replaced since`}
                              </span>
                            </div>
                          ))}
                          {!f.matches.some((m) => m.current === (f.stored === "current")) && (
                            <div className="small text-muted-foreground">
                              {f.matches.length === 0
                                ? "You do not have access to it."
                                : "It is also the current version of a secret you do not have access to."}
                            </div>
                          )}
                        </>
                      ),
                    },
                  ]
                : []),
              {
                label: "File",
                value: (
                  <a className="mono" href={lineUrl(f)} target="_blank" rel="noreferrer">
                    <Path p={`${f.path}:${f.line}`} />
                  </a>
                ),
              },
              ...(f.commit
                ? [{ label: "Oldest commit", value: <span className="mono">{f.commit.slice(0, 12)}</span> }]
                : []),
              { label: "Found in", value: plural(f.places, "place") },
              { label: "First seen", value: <When at={secs(f.first_seen_at)} /> },
              { label: "Last seen", value: <When at={secs(f.last_seen_at)} /> },
              { label: "Rule", value: <span className="mono">{f.rule}</span> },
              {
                label: "Confidence",
                value: (
                  <>
                    <Sure level={f.confidence} />
                    <div className="small text-muted-foreground">{sure.about}</div>
                  </>
                ),
              },
              {
                label: "Status",
                value: (
                  <>
                    {stateLabel(f.state)}
                    {f.reason && ` (${reasonLabel(f.reason).toLowerCase()})`}
                    {!open && f.decided_at && (
                      <div className="small text-muted-foreground">
                        {f.decided_by && `${decider(f.decided_by)}, `}
                        <When at={secs(f.decided_at)} />
                      </div>
                    )}
                  </>
                ),
              },
            ]}
          />
        </Card>
        {open && (
          <Card variant="panel" className="panel block" role="region" aria-labelledby="fd-do">
            <h2 id="fd-do">What to do</h2>
            <ol className="sc-steps">
              {steps(f).map((s) => (
                <li key={s}>{s}</li>
              ))}
              <li>Mark the finding as resolved.</li>
            </ol>
          </Card>
        )}
      </div>
      {closing && (
        <CloseFinding
          finding={f}
          to={closing}
          onClose={() => setClosing(null)}
          onDone={(x) => {
            setF(x);
            setClosing(null);
            say(`Marked as ${stateLabel(x.state).toLowerCase()}`);
          }}
        />
      )}
    </section>
  );
}
