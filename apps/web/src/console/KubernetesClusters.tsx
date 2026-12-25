// Kubernetes clusters that pull one of the project's environments. The operator in the cluster asks for the secrets and
// opens them there: its token is made in this browser, shown once, and the API keeps only a hash of it and the public
// half of its key. Only those who manage the project see this part of the page.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useEffect, useState, type FormEvent } from "react";
import { Dropdown, Option } from "../Dropdown";
import { Copyable } from "./AwsRoleTrust";
import { DocsLink } from "./docs";
import { Empty, Icon, ago } from "./kit";
import { send, type LiveCluster } from "./live";
import { useLive } from "./live-updates";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { envsOf } from "./pages/lifecycleStore";

/** A name Kubernetes takes, from a project's and an environment's. */
export function kubernetesName(...parts: string[]): string {
  const name = parts
    .join("-")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63)
    .replace(/-+$/, "");
  return name || "locksmith";
}

/** The commands that install the operator. The token is pasted into the first one, so no shell history holds it. */
export function installCommands(url: string, secret: string): { token: string; install: string } {
  const release = `locksmith-${secret}`.slice(0, 53).replace(/-+$/, "");
  return {
    token: `kubectl create secret generic ${release}-token --from-file=token=/dev/stdin`,
    install: [
      `helm install ${release} oci://ghcr.io/locksmith-hq/charts/locksmith-operator \\`,
      `  --set url=${url} \\`,
      `  --set secretName=${secret} \\`,
      `  --set tokenSecret.name=${release}-token`,
    ].join("\n"),
  };
}

function Command({ value }: { value: string }) {
  return (
    <CodeBlock size="sm">
      <CodeBlockContent language="bash">{value}</CodeBlockContent>
      <CodeBlockActions>
        <CodeBlockCopyButton value={value} />
      </CodeBlockActions>
    </CodeBlock>
  );
}

function AddCluster({
  project,
  onClose,
  onMade,
}: {
  project: string;
  onClose: () => void;
  onMade: (k: LiveCluster) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [made, setMade] = useState<{ cluster: LiveCluster; token: string; url: string }>();
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError("");
    send((r) => r.addCluster(project, String(form.get("env") ?? ""), String(form.get("name") ?? "").trim())).then(
      (got) => {
        setBusy(false);
        if (!got) return;
        setMade(got);
        onMade(got.cluster);
      },
      (err: Error) => {
        setError(err.message);
        setBusy(false);
      },
    );
  };
  if (made) {
    const commands = installCommands(made.url, kubernetesName(project, made.cluster.env));
    return (
      <Modal onClose={onClose} wide locked>
        <ModalHeader>
          <ModalTitle>Install the operator in {made.cluster.name}</ModalTitle>
          <ModalDescription>
            Copy the token now: it is shown once. Whoever has it can read every secret of {made.cluster.env}.
          </ModalDescription>
          <DocsLink topic="kubernetes" />
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
          <Copyable id="cluster-token" label="Cluster token" value={made.token} />
          <Field>
            <FieldLabel>1. Save the token in the cluster</FieldLabel>
            <Command value={commands.token} />
            <FieldDescription>Run it, paste the token, then press Enter and Ctrl-D.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel>2. Install the operator</FieldLabel>
            <Command value={commands.install} />
            <FieldDescription>
              It writes the Kubernetes Secret <code>{kubernetesName(project, made.cluster.env)}</code> in the current
              namespace, and updates it within a minute of a change here.
            </FieldDescription>
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button type="button" onClick={onClose}>
            Done
          </Button>
        </ModalFooter>
      </Modal>
    );
  }
  return (
    <Modal onClose={onClose}>
      <form className="contents" onSubmit={submit} aria-label="Add a Kubernetes cluster">
        <ModalHeader>
          <ModalTitle>Add a Kubernetes cluster</ModalTitle>
          <ModalDescription>
            An operator in your cluster pulls one environment into a Kubernetes Secret. The cluster calls Locksmith, so
            you open nothing to the outside.
          </ModalDescription>
          <DocsLink topic="kubernetes" />
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
          <Field>
            <FieldLabel required htmlFor="cluster-name">
              Name
            </FieldLabel>
            <Input id="cluster-name" name="name" required maxLength={100} autoComplete="off" />
          </Field>
          <Field>
            <FieldLabel required>Environment</FieldLabel>
            <Dropdown aria-required name="env" aria-label="Environment">
              {envsOf(project).map((e) => (
                <Option key={e}>{e}</Option>
              ))}
            </Dropdown>
          </Field>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            Add cluster
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function KubernetesClusters({ project, say }: { project: string; say: (note: string) => void }) {
  const [clusters, setClusters] = useState<LiveCluster[]>();
  const [failed, setFailed] = useState("");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<LiveCluster>();
  useEffect(() => {
    let current = true;
    send((r) => r.listClusters(project)).then(
      (all) => current && setClusters(all ?? []),
      (e: Error) => current && setFailed(e.message),
    );
    return () => {
      current = false;
    };
  }, [project]);
  // A cluster that gets a value for the first time shows without a reload. A pull that changed nothing tells nobody.
  useLive("syncs", () => {
    send((r) => r.listClusters(project)).then(
      (all) => all && setClusters(all),
      () => {},
    );
  });
  return (
    <>
      <div className="mt-8 mb-3 flex items-center justify-between gap-3">
        <h2 className="m-0 text-base font-semibold">Kubernetes clusters</h2>
        <Button type="button" variant="outline" size="sm" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add cluster
        </Button>
      </div>
      {failed && (
        <Alert variant="destructive">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      {clusters?.length === 0 && (
        <Empty icon="relay">
          <b>No clusters.</b> Add one to keep a Kubernetes Secret equal to an environment.
        </Empty>
      )}
      {!!clusters?.length && (
        <Table aria-label="Kubernetes clusters">
          <TableHeader>
            <TableRow>
              <TableHead>Cluster</TableHead>
              <TableHead>Environment</TableHead>
              <TableHead>Last pull</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {clusters.map((k) => (
              <TableRow key={k.id}>
                <TableCell className="font-medium">{k.name}</TableCell>
                <TableCell>{k.env}</TableCell>
                <TableCell className="text-sm text-muted-foreground">
                  {k.last_pulled_at ? ago(Date.parse(k.last_pulled_at) / 1000) : "Never"}
                </TableCell>
                <TableCell className="text-right">
                  <RowActions name={k.name} actions={[{ label: "Remove", run: () => setRemoving(k), danger: true }]} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {adding && (
        <AddCluster
          project={project}
          onClose={() => setAdding(false)}
          onMade={(k) => setClusters((all) => [...(all ?? []), k])}
        />
      )}
      {removing && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRemoving(undefined)}
          title={`Remove ${removing.name}?`}
          confirmLabel="Remove"
          onConfirm={() => {
            const k = removing;
            setRemoving(undefined);
            send((r) => r.removeCluster(k.id)).then(
              () => {
                setClusters((all) => all?.filter((x) => x.id !== k.id));
                say(`Removed ${k.name}`);
              },
              (e: Error) => say(e.message),
            );
          }}
        >
          Its token stops working at once. The Kubernetes Secret it wrote stays in the cluster until you delete it
          there.
        </ConfirmDialog>
      )}
    </>
  );
}
