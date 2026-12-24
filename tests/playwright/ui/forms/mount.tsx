// Forms the sample console has no button for, because they need an API: drawn alone, from source, by forms.spec.ts.
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import type { ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { AddConnection } from "../../../../apps/web/src/console/AddConnection";
import { AwsRoleTrust } from "../../../../apps/web/src/console/AwsRoleTrust";
import { FormSteps } from "../../../../apps/web/src/console/FormSteps";
import { GcpServiceAccountTrust } from "../../../../apps/web/src/console/GcpServiceAccountTrust";
import { Modal, ModalTitle } from "../../../../apps/web/src/console/Modal";
import { SYNC_CATALOG } from "@locksmith/integrations";
import { SyncModal } from "../../../../apps/web/src/console/pages/syncs";
import { sampleProviders } from "../../../../apps/web/src/console/sampleProviders";

/** The systems that can be connected, by the name the catalog shows. */
export const providers = sampleProviders
  .filter((p) => p.available)
  .map(({ id, name }) => ({ id, name: SYNC_CATALOG.find((t) => t.id === id)?.name ?? name }));

let root: Root | undefined;
const draw = (form: ReactNode) => {
  root = createRoot(document.body.appendChild(document.createElement("div")));
  root.render(form);
};
export const clear = () => root?.unmount();

const nothing = () => {};

/** The form that adds a sync to `provider`, asking for everything it can ask. */
export function addSync(provider: string) {
  const connection = { id: "con_1", name: `${provider} production`, provider, config: {}, credentials: {} };
  draw(
    <SyncModal
      project="acme-api"
      projects={["acme-api", "billing"]}
      onProject={nothing}
      connections={[connection] as never}
      providers={sampleProviders}
      connectionId={connection.id}
      fresh
      onConnectNew={nothing}
      onClose={nothing}
      onMade={nothing}
    />,
  );
}

/** Adding `provider` from a project's page: for that project only. */
export function connectInProject(provider: string) {
  draw(
    <AddConnection
      providers={sampleProviders.filter((p) => p.id === provider)}
      project="acme-api"
      onClose={nothing}
      onConnect={async () => {}}
    />,
  );
}

/** The sign-in step of a connection that trusts this install's own cloud identity (AddConnection.tsx). */
export function cloudSignIn(cloud: "aws" | "gcp") {
  const field = (label: string) => (
    <Field key={label}>
      <FieldLabel>{label}</FieldLabel>
      <Input />
    </Field>
  );
  draw(
    <Modal onClose={nothing}>
      <FormSteps
        label="Connect"
        header={<ModalTitle>Connect a cloud</ModalTitle>}
        submit="Connect"
        onSubmit={nothing}
        steps={[
          // AWS also asks for a region; for Google Cloud the name is all, so it is on the sign-in step.
          ...(cloud === "aws" ? [{ name: "Details", body: field("Name") }] : []),
          {
            name: "Sign-in",
            body: (
              <>
                {cloud === "gcp" ? (
                  <div className="grid items-start gap-5 sm:grid-cols-2">
                    {field("Name")}
                    {field("Sign in with")}
                  </div>
                ) : (
                  field("Sign in with")
                )}
                {cloud === "aws" ? (
                  <AwsRoleTrust
                    id="aws"
                    provider="aws-secrets-manager"
                    setup={{
                      available: true,
                      principal: "arn:aws:iam::111122223333:role/locksmith-gateway",
                      external_id: "org_7Hq2Lm",
                      template: "AWSTemplateFormatVersion: 2010-09-09",
                      template_url: "https://templates.example.com/locksmith-sync-role.yaml",
                    }}
                  />
                ) : (
                  <GcpServiceAccountTrust
                    id="gcp"
                    setup={{
                      available: true,
                      principal: "gateway@locksmith-test.iam.gserviceaccount.com",
                      account_id: "locksmith-1a2b3c4d5e",
                    }}
                  />
                )}
              </>
            ),
          },
          {
            name: cloud === "aws" ? "Role" : "Service account",
            body: field(cloud === "aws" ? "Role ARN" : "Service account email"),
          },
        ]}
      />
    </Modal>,
  );
}
