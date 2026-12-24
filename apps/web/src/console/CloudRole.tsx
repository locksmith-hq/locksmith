// A cloud role: a secret with no value. The gateway signs in to a role of the workspace's AWS account with its own
// identity, so there is no access key to store, leak or rotate. Adding one asks for a name only, because its external
// ID exists once it does; its row then says what the role in AWS must trust.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { Spinner } from "@locksmith-hq/ui/spinner";
import type { AwsRoleSetup } from "@locksmith/control-plane-client";
import { useEffect, useState } from "react";
import { AwsRoleTrust } from "./AwsRoleTrust";
import type { Secret } from "./data";
import { isLive, send } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

/** What the sample workspace shows in place of a real gateway's identity. */
const SAMPLE: AwsRoleSetup = {
  available: true,
  principal: "arn:aws:iam::111122223333:role/locksmith-gateway",
  external_id: "sec_7Kq2mZx9TbR4pL",
  template: "AWSTemplateFormatVersion: '2010-09-09'\n",
};

/** Whether this install's gateway has an AWS identity a role can trust; false until the API says so. */
export function useCloudRoles(ask: boolean): boolean {
  const [offered, setOffered] = useState(!isLive());
  useEffect(() => {
    if (!ask || !isLive()) return;
    let on = true;
    send((r) => r.awsRole()).then(
      (setup) => on && setOffered(!!setup?.available),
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
      <form className="contents" onSubmit={add} aria-label="Add an AWS role" aria-busy={saving}>
        <ModalHeader>
          <ModalTitle>Add an AWS role to {env}</ModalTitle>
          <ModalDescription>
            Agents get AWS access with no access key stored anywhere. Name it here; the next screen says what the role
            in your AWS account must trust.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <KeyNameField
            inert={saving}
            value={typed}
            onValueChange={setTyped}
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

/** Signs in to the role once, before the binding is saved. Give it a `key` of the role, so an answer never outlives it. */
export function TestCloudRole({
  s,
  roleArn,
  region,
  ready,
}: {
  s: { project: string; env: string; id: string };
  roleArn: string;
  region: string;
  ready: boolean;
}) {
  const [testing, setTesting] = useState(false);
  const [account, setAccount] = useState<string>();
  const [error, setError] = useState<string>();
  const test = () => {
    setTesting(true);
    setAccount(undefined);
    setError(undefined);
    send((r) => r.testAwsRole(s.project, s.env, s.id, roleArn, region))
      .then(
        // Sample data has no gateway: the account is the role's own.
        (id) => setAccount(id ?? roleArn.split(":")[4]),
        (e: Error) => setError(e.message),
      )
      .finally(() => setTesting(false));
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button type="button" size="sm" variant="outline" disabled={!ready || testing} onClick={test}>
        {testing && <Spinner />}
        {testing ? "Testing…" : "Test role"}
      </Button>
      <p role="status" className={error ? "m-0 text-[13px] text-destructive" : "m-0 text-[13px] text-muted-foreground"}>
        {error ?? (account ? `The gateway signed in to AWS account ${account}.` : "")}
      </p>
    </div>
  );
}

/** A cloud role's row, opened: what the role in AWS must trust, and where to say which role it is. */
export function CloudRoleSetup({ s }: { s: Secret }) {
  const [setup, setSetup] = useState<AwsRoleSetup | null>(isLive() ? null : SAMPLE);
  const [error, setError] = useState<string>();
  useEffect(() => {
    if (!isLive()) return;
    let on = true;
    send((r) => r.secretAwsRole(s.project, s.env, s.id)).then(
      (x) => on && x && setSetup(x),
      (e: Error) => on && setError(e.message),
    );
    return () => {
      on = false;
    };
  }, [s.project, s.env, s.id]);
  return (
    <div className="grid gap-4">
      <div>
        <h3 className="m-0 text-sm font-semibold">Role in AWS</h3>
        <p className="m-0 text-[13px] text-muted-foreground">
          The gateway signs in to it with its own identity. No access key is stored, so there is nothing to rotate.
        </p>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>The trust settings did not load: {error}</AlertDescription>
        </Alert>
      ) : !setup ? (
        <Spinner />
      ) : !setup.available ? (
        <Alert>
          <AlertDescription>
            This install's gateway has no AWS identity, so it cannot sign in to a role.
          </AlertDescription>
        </Alert>
      ) : (
        <div className="max-w-xl">
          <AwsRoleTrust setup={setup} id={`role-${s.id}`} />
        </div>
      )}
      <p className="m-0 text-[13px] text-muted-foreground">
        Then add a binding with {s.name} and the role's ARN on the <a href="#/access/bindings">Bindings</a> page, and
        give agents access to it as to any secret.
      </p>
    </div>
  );
}
