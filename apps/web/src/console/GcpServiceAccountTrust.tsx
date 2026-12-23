// The service account sign-in of a Google Cloud connection, without a key: the name the customer's service account
// must have (it ends with this workspace's suffix), who may make tokens for it (this install's gateway identity), and
// the gcloud commands that set both up.
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { FieldDescription } from "@locksmith-hq/ui/field";
import type { GcpServiceAccountSetup } from "@locksmith/control-plane-client";

import { Copyable } from "./AwsRoleTrust";

function commands(setup: GcpServiceAccountSetup): string {
  return `PROJECT_ID=your-project-id
ACCOUNT=${setup.account_id}@$PROJECT_ID.iam.gserviceaccount.com

gcloud services enable secretmanager.googleapis.com iamcredentials.googleapis.com --project "$PROJECT_ID"
gcloud iam service-accounts create ${setup.account_id} --project "$PROJECT_ID"
gcloud projects add-iam-policy-binding "$PROJECT_ID" \\
  --member "serviceAccount:$ACCOUNT" --role roles/secretmanager.admin --condition None
gcloud iam service-accounts add-iam-policy-binding "$ACCOUNT" --project "$PROJECT_ID" \\
  --member "serviceAccount:${setup.principal ?? ""}" --role roles/iam.serviceAccountTokenCreator`;
}

/** Shown above the Service account email field when service account impersonation is picked. */
export function GcpServiceAccountTrust({ setup, id }: { setup: GcpServiceAccountSetup; id: string }) {
  const script = commands(setup);
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4" data-testid="gcp-service-account-trust">
      <Copyable id={`${id}-account-id`} label="Service account ID" value={setup.account_id} />
      <Copyable id={`${id}-principal`} label="Trusted principal" value={setup.principal ?? ""} />
      <FieldDescription>
        Create a service account with this ID in your project and give the trusted principal the Service Account Token
        Creator role on it, then paste its email below. These commands do both. The ID belongs to this workspace, so no
        other workspace can use the account.
      </FieldDescription>
      <CodeBlock size="sm">
        <CodeBlockContent language="bash">{script}</CodeBlockContent>
        <CodeBlockActions>
          <CodeBlockCopyButton value={script} />
        </CodeBlockActions>
      </CodeBlock>
    </div>
  );
}
