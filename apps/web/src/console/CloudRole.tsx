// A cloud role: a secret with no value. The gateway signs in to the workspace's AWS account or Google Cloud project with
// its own identity, so there is no key to store, leak or rotate. Adding one asks for a name only, because its own ID,
// which the cloud must require, exists once it does; its row then says what to trust.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { AwsRoleSetup, GcpAccessSetup } from "@locksmith/control-plane-client";
import { useEffect, useState } from "react";
import { AwsRoleTrust } from "./AwsRoleTrust";
import type { Secret } from "./data";
import { GcpAccessTrust } from "./GcpAccessTrust";
import { isLive, send } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { setting } from "./runtimeSettings";

/** What the sample workspace shows in place of a real gateway's identity. */
const SAMPLE: AwsRoleSetup = {
  available: true,
  principal: "arn:aws:iam::111122223333:role/locksmith-gateway",
  external_id: "sec_7Kq2mZx9TbR4pL",
  template: "AWSTemplateFormatVersion: '2010-09-09'\n",
};

const SAMPLE_GCP: GcpAccessSetup = {
  available: true,
  issuer: "https://gateway.example.com/v1/workload/org_4Yt8wQm2Zr",
  subject: SAMPLE.external_id,
};

/**
 * Whether a cloud can trust this install's gateway: Google reads its https address, and AWS trusts an identity that the
 * API says it has.
 */
export function useCloudRoles(ask: boolean): boolean {
  const [offered, setOffered] = useState(!isLive() || !!setting("VITE_GATEWAY_URL")?.startsWith("https://"));
  useEffect(() => {
    if (!ask || !isLive()) return;
    let on = true;
    send((r) => r.awsRole()).then(
      (setup) => on && setup?.available && setOffered(true),
      () => undefined,
    );
    return () => {
      on = false;
    };
  }, [ask]);
  return ask && offered;
}

/** Names the cloud role; `onAdded` gets its id, or none on sample data. */
export function AddCloudRole({
  project,
  env,
  taken,
  onAdded,
  onClose,
}: {
  project: string;
  env: string;
  taken: string[];
  onAdded: (name: string, id: string | undefined) => void;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  const name = keyName(typed);
  const bad = !name || /^\d/.test(name) || taken.includes(name);
  const add = (e: React.FormEvent) => {
    e.preventDefault();
    if (saving || bad) return;
    setSaving(true);
    setError(undefined);
    send((r) => r.addCloudRole(project, env, name)).then(
      (id) => onAdded(name, id),
      (err: Error) => {
        setSaving(false);
        setError(`${name} was not added: ${err.message}`);
      },
    );
  };
  return (
    <Modal onClose={() => !saving && onClose()}>
      <form className="contents" onSubmit={add} aria-label="Add a cloud role" aria-busy={saving}>
        <ModalHeader>
          <ModalTitle>Add a cloud role to {env}</ModalTitle>
          <ModalDescription>
            Agents get AWS or Google Cloud access with no key stored anywhere. Name it here; the next screen says what
            your cloud must trust.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <KeyNameField
            inert={saving}
            value={typed}
            onValueChange={setTyped}
            placeholder="AWS deploy role"
            environment={env}
            taken={saving ? [] : taken}
          />
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="ghost" type="button" disabled={saving} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={saving || (typed !== "" && bad)}>
            {saving && <Spinner />}
            {saving ? "Adding…" : "Add role"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

interface Place {
  project: string;
  env: string;
  id: string;
}

/** Signs in once, before the binding is saved. `reached` says what an answer means. */
function TestSignIn({ label, ready, test }: { label: string; ready: boolean; test: () => Promise<string> }) {
  const [testing, setTesting] = useState(false);
  const [reached, setReached] = useState<string>();
  const [error, setError] = useState<string>();
  const run = () => {
    setTesting(true);
    setReached(undefined);
    setError(undefined);
    test()
      .then(setReached, (e: Error) => setError(e.message))
      .finally(() => setTesting(false));
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button type="button" size="sm" variant="outline" disabled={!ready || testing} onClick={run}>
        {testing && <Spinner />}
        {testing ? "Testing…" : label}
      </Button>
      <p role="status" className={error ? "m-0 text-[13px] text-destructive" : "m-0 text-[13px] text-muted-foreground"}>
        {error ?? (reached ? `Locksmith signed in to ${reached}.` : "")}
      </p>
    </div>
  );
}

/** Tries the AWS role. Give it a `key` of the role, so an answer never outlives it. */
export function TestCloudRole({
  s,
  roleArn,
  region,
  ready,
}: {
  s: Place;
  roleArn: string;
  region: string;
  ready: boolean;
}) {
  // Sample data has no gateway: the account is the role's own.
  const test = () =>
    send((r) => r.testAwsRole(s.project, s.env, s.id, roleArn, region)).then(
      (id) => `AWS account ${id ?? roleArn.split(":")[4]}`,
    );
  return <TestSignIn label="Test role" ready={ready} test={test} />;
}

/** Tries the Google Cloud provider and service account, the same way. */
export function TestGcpAccess({
  s,
  provider,
  account,
  ready,
}: {
  s: Place;
  provider: string;
  account: string;
  ready: boolean;
}) {
  const test = () =>
    send((r) => r.testGcpAccess(s.project, s.env, s.id, provider, account)).then(
      (number) => `Google Cloud project ${number ?? provider.split("/")[1]}`,
    );
  return <TestSignIn label="Test access" ready={ready} test={test} />;
}

type Cloud = "aws" | "gcp";

/** A cloud role's row, opened: what the cloud must trust, and where to say which role or provider it is. */
export function CloudRoleSetup({ s }: { s: Secret }) {
  const [cloud, setCloud] = useState<Cloud>("aws");
  const [aws, setAws] = useState<AwsRoleSetup | null>(isLive() ? null : SAMPLE);
  const [gcp, setGcp] = useState<GcpAccessSetup | null>(isLive() ? null : SAMPLE_GCP);
  const [error, setError] = useState<string>();
  useEffect(() => {
    if (!isLive()) return;
    let on = true;
    Promise.all([
      send((r) => r.secretAwsRole(s.project, s.env, s.id)),
      send((r) => r.secretGcpAccess(s.project, s.env, s.id)),
    ]).then(
      ([a, g]) => {
        if (!on || !a || !g) return;
        setAws(a);
        setGcp(g);
        // The cloud this install can use, when it is only one.
        if (!a.available && g.available) setCloud("gcp");
      },
      (e: Error) => on && setError(e.message),
    );
    return () => {
      on = false;
    };
  }, [s.project, s.env, s.id]);
  const id = `role-${s.id}`;
  return (
    <div className="grid gap-4">
      <div>
        <h3 className="m-0 text-sm font-semibold">Trust in your cloud</h3>
        <p className="m-0 text-[13px] text-muted-foreground">
          Locksmith signs in with its own identity. No key is stored, so there is nothing to rotate.
        </p>
      </div>
      <ToggleGroup
        type="single"
        value={cloud}
        onValueChange={(v) => v && setCloud(v as Cloud)}
        aria-label="Cloud"
        className="w-full max-w-xs"
      >
        <ToggleGroupItem value="aws" className="flex-1">
          AWS
        </ToggleGroupItem>
        <ToggleGroupItem value="gcp" className="flex-1">
          Google Cloud
        </ToggleGroupItem>
      </ToggleGroup>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>The trust settings did not load: {error}</AlertDescription>
        </Alert>
      ) : !aws || !gcp ? (
        <Spinner />
      ) : !(cloud === "aws" ? aws : gcp).available ? (
        <Alert>
          <AlertDescription>
            {cloud === "aws"
              ? "This install's gateway has no AWS identity, so it cannot sign in to a role."
              : "Google Cloud reads the gateway's https address, and this install's gateway has none."}
          </AlertDescription>
        </Alert>
      ) : (
        <div className="max-w-xl">
          {cloud === "aws" ? <AwsRoleTrust setup={aws} id={id} /> : <GcpAccessTrust setup={gcp} id={id} />}
        </div>
      )}
      <p className="m-0 text-[13px] text-muted-foreground">
        Then add a binding with {s.name} and {cloud === "aws" ? "the role's ARN" : "the provider's name"} on the{" "}
        <a href="#/access/bindings">Bindings</a> page, and give agents access to it as to any secret.
      </p>
    </div>
  );
}
