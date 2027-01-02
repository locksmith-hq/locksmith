// Issuing a certificate.
import { CSR_COMMAND, href, type Say, useLoaded } from "./parts";
import { useState } from "react";
import { can } from "../../permissions";
import {
  PROFILES,
  algorithmName,
  canIssue,
  csrProblem,
  daysLeft,
  dnsProblem,
  issue,
  mainName,
  usePki,
} from "../certs-data";
import { Button } from "@locksmith-hq/ui/button";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { Modal, ModalDescription, ModalTitle } from "../../Modal";
import { FormSteps } from "../../FormSteps";
import { DocsLink } from "../../docs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Dropdown, Option } from "../../../Dropdown";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { Input } from "@locksmith-hq/ui/input";

/**
 * "Issue certificate", or, while no authority can sign, the button turned off with the reason in a tooltip. A button
 * that is off takes no hover or focus, so the span around it does; a tap opens the tooltip too.
 */
export function IssueButton({ pki, onIssue }: { pki: ReturnType<typeof useLoaded>; onIssue: () => void }) {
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

/** Signs a pasted certificate request with one of the authorities. The private key never leaves where it was made. */
export function IssueDialog({ open, onClose, say, ca }: { open: boolean; onClose: () => void; say: Say; ca?: string }) {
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
