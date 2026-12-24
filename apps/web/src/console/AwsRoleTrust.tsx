// The IAM role sign-in of an AWS connection: what the customer's role trusts (this install's gateway identity), the
// external id it requires (this workspace's id), and the CloudFormation template that makes the role, as a
// quick-create link when the install publishes the template, and as a download.
import { Button } from "@locksmith-hq/ui/button";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import type { AwsRoleSetup } from "@locksmith/control-plane-client";

/** The template's `Service` parameter for each AWS provider. */
const SERVICE: Record<string, string> = {
  "aws-secrets-manager": "secretsmanager",
  "aws-parameter-store": "ssm",
};

/** The AWS console's page that makes a stack from a published template, with its parameters filled in. */
function quickCreateUrl(setup: AwsRoleSetup, provider: string, region?: string): string | null {
  if (!setup.template_url || !setup.principal) return null;
  const q = new URLSearchParams({
    templateURL: setup.template_url,
    stackName: "locksmith-sync",
    param_TrustedPrincipal: setup.principal,
    param_ExternalId: setup.external_id,
    param_Service: SERVICE[provider] ?? "secretsmanager",
  });
  const r = region && /^[a-z]{2}(-[a-z]+)+-[0-9]+$/.test(region) ? `region=${region}` : "";
  return `https://console.aws.amazon.com/cloudformation/home?${r}#/stacks/quickcreate?${q}`;
}

/** A read-only value to copy into the other company's console. */
export function Copyable({ id, label, value }: { id: string; label: string; value: string }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <InputGroup>
        <InputGroupInput id={id} readOnly value={value} className="font-mono text-xs" />
        <InputGroupAddon align="inline-end">
          <CopyButton value={value} label={label.toLowerCase()} />
        </InputGroupAddon>
      </InputGroup>
    </Field>
  );
}

/** What the role must trust: for a sync's connection to `provider`, or (none) for a role agents get credentials of. */
export function AwsRoleTrust({ setup, provider, id }: { setup: AwsRoleSetup; provider?: string; id: string }) {
  const href = `data:application/x-yaml;charset=utf-8,${encodeURIComponent(setup.template)}`;
  const quick = provider ? quickCreateUrl(setup, provider) : null;
  return (
    <div className="grid gap-4" data-testid="aws-role-trust">
      <Copyable id={`${id}-principal`} label="Trusted principal" value={setup.principal ?? ""} />
      <Copyable id={`${id}-external-id`} label="External ID" value={setup.external_id} />
      <FieldDescription>
        {provider
          ? "Create a role in your AWS account that trusts this principal and requires this external ID, then paste its ARN in the next step. The template makes one with access to the name prefix or path you choose only."
          : "Create a role in your AWS account that trusts this principal and requires this external ID. The template makes one with the managed policies you list: they are the most an agent can ever do with it."}
      </FieldDescription>
      <div className="flex flex-wrap gap-2">
        {quick && (
          <Button asChild size="sm">
            <a href={quick} target="_blank" rel="noreferrer">
              Create the role in AWS
            </a>
          </Button>
        )}
        <Button asChild size="sm" variant="outline">
          <a href={href} download={provider ? "locksmith-sync-role.yaml" : "locksmith-agent-role.yaml"}>
            Download CloudFormation template
          </a>
        </Button>
      </div>
    </div>
  );
}
