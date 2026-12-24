// Google Cloud access for a cloud role: the issuer a workload identity provider in the customer's project trusts (this
// workspace's address at the gateway), the one subject to give access to, and the gcloud commands that set both up.
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { FieldDescription } from "@locksmith-hq/ui/field";
import type { GcpAccessSetup } from "@locksmith/control-plane-client";

import { Copyable } from "./AwsRoleTrust";

const commands = (setup: GcpAccessSetup) => `PROJECT_ID=your-project-id
ACCOUNT=agents@$PROJECT_ID.iam.gserviceaccount.com
NUMBER=$(gcloud projects describe "$PROJECT_ID" --format 'value(projectNumber)')
POOL=projects/$NUMBER/locations/global/workloadIdentityPools/locksmith

# Once for each project
gcloud services enable sts.googleapis.com iamcredentials.googleapis.com --project "$PROJECT_ID"
gcloud iam workload-identity-pools create locksmith --location global --project "$PROJECT_ID"
gcloud iam workload-identity-pools providers create-oidc gateway --location global --project "$PROJECT_ID" \\
  --workload-identity-pool locksmith --attribute-mapping google.subject=assertion.sub \\
  --issuer-uri "${setup.issuer ?? ""}"

# For each cloud role: this one may act as the service account
gcloud iam service-accounts add-iam-policy-binding "$ACCOUNT" --project "$PROJECT_ID" \\
  --role roles/iam.workloadIdentityUser \\
  --member "principal://iam.googleapis.com/$POOL/subject/${setup.subject}"

# The provider to paste in the binding
echo "$POOL/providers/gateway"`;

export function GcpAccessTrust({ setup, id }: { setup: GcpAccessSetup; id: string }) {
  const script = commands(setup);
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4" data-testid="gcp-access-trust">
      <Copyable id={`${id}-issuer`} label="Issuer" value={setup.issuer ?? ""} />
      <Copyable id={`${id}-subject`} label="Subject" value={setup.subject} />
      <FieldDescription>
        Add a workload identity provider that trusts this issuer to your project, and let this subject act as a service
        account. What the account may do is the most an agent can ever do with it. These commands do both.
      </FieldDescription>
      <CodeBlock size="sm">
        <CodeBlockContent language="bash" className="max-h-48 overflow-auto">
          {script}
        </CodeBlockContent>
        <CodeBlockActions>
          <CodeBlockCopyButton value={script} />
        </CodeBlockActions>
      </CodeBlock>
    </div>
  );
}
