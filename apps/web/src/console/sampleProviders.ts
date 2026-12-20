// Sample data: the built-in sync providers as the API lists them (GET /v1/integrations/providers), made from
// crates/ls-providers/manifests by hand-run script. The live console reads the API instead.
import type { IntegrationProvider } from "@locksmith/control-plane-client";

export const sampleProviders: IntegrationProvider[] = [
  {
    id: "aws-parameter-store",
    name: "AWS Parameter Store",
    category: "cloud",
    docs: "https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html",
    capabilities: {
      import: true,
      sync_out: true,
      delete: true,
      write_only: false,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Access key",
        fields: [
          {
            name: "access_key_id",
            label: "Access key ID",
            sealed: false,
            required: true,
            example: "AKIAIOSFODNN7EXAMPLE",
          },
          {
            name: "secret_access_key",
            label: "Secret access key",
            sealed: true,
            required: true,
            help: "An IAM user's access key with ssm:GetParametersByPath, GetParameters, PutParameter and DeleteParameters on the path.",
          },
        ],
      },
    ],
    config: [
      { name: "region", label: "Region", sealed: false, required: true, example: "us-east-1" },
      { name: "endpoint", label: "Endpoint URL", sealed: false, required: false },
    ],
    scope: [{ name: "path", label: "Path", sealed: false, required: true, example: "/acme/production" }],
    check_scope: ["path"],
    options: [],
    available: true,
  },
  {
    id: "aws-secrets-manager",
    name: "AWS Secrets Manager",
    category: "cloud",
    docs: "https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html",
    capabilities: {
      import: true,
      sync_out: true,
      delete: true,
      write_only: false,
      granularity: ["per-key", "json-blob"],
    },
    auth: [
      {
        method: "api-key",
        label: "Access key",
        fields: [
          {
            name: "access_key_id",
            label: "Access key ID",
            sealed: false,
            required: true,
            example: "AKIAIOSFODNN7EXAMPLE",
          },
          {
            name: "secret_access_key",
            label: "Secret access key",
            sealed: true,
            required: true,
            help: "An IAM user's access key with secretsmanager:ListSecrets, DescribeSecret, GetSecretValue, CreateSecret, PutSecretValue, RestoreSecret and DeleteSecret.",
          },
        ],
      },
      {
        method: "aws-role",
        label: "IAM role",
        fields: [
          {
            name: "role_arn",
            label: "Role ARN",
            sealed: false,
            required: true,
            example: "arn:aws:iam::123456789012:role/locksmith-sync",
          },
        ],
      },
    ],
    config: [
      { name: "region", label: "Region", sealed: false, required: true, example: "us-east-1" },
      { name: "endpoint", label: "Endpoint URL", sealed: false, required: false },
    ],
    scope: [{ name: "prefix", label: "Name prefix", sealed: false, required: true, example: "acme/production/" }],
    check_scope: [],
    options: [],
    available: true,
  },
  {
    id: "bitbucket",
    name: "Bitbucket Pipelines",
    category: "ci",
    docs: "https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pipelines/",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Repository access token",
        fields: [
          {
            name: "token",
            label: "Access token",
            sealed: true,
            required: true,
            help: "Repository settings > Access tokens, with Pipelines: Edit variables.",
          },
        ],
      },
    ],
    config: [],
    scope: [
      {
        name: "workspace",
        label: "Workspace",
        sealed: false,
        required: true,
        example: "acme",
      },
      {
        name: "repo_slug",
        label: "Repository",
        sealed: false,
        required: true,
        example: "web",
      },
    ],
    check_scope: ["workspace", "repo_slug"],
    options: [],
    available: true,
  },
  {
    id: "circleci",
    name: "CircleCI",
    category: "ci",
    docs: "https://circleci.com/docs/api/v2/",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Personal API token",
        fields: [
          {
            name: "token",
            label: "API token",
            sealed: true,
            required: true,
            help: "User Settings > Personal API Tokens.",
          },
        ],
      },
    ],
    config: [],
    scope: [
      {
        name: "vcs",
        label: "Code host",
        sealed: false,
        required: true,
        default: "gh",
        choices: ["gh", "bb", "circleci"],
      },
      {
        name: "org",
        label: "Organization",
        sealed: false,
        required: true,
        example: "acme",
      },
      {
        name: "repo",
        label: "Project",
        sealed: false,
        required: true,
        example: "web",
      },
    ],
    check_scope: [],
    options: [],
    available: true,
  },
  {
    id: "cloudflare-workers",
    name: "Cloudflare Workers",
    category: "hosting",
    docs: "https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/secrets/",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "API token",
        fields: [
          {
            name: "token",
            label: "API token",
            sealed: true,
            required: true,
            help: "My Profile > API Tokens, with Workers Scripts: Edit.",
          },
        ],
      },
    ],
    config: [
      {
        name: "account_id",
        label: "Account ID",
        sealed: false,
        required: true,
        pattern: "[a-f0-9]{32}",
      },
    ],
    scope: [
      {
        name: "script",
        label: "Worker name",
        sealed: false,
        required: true,
        example: "api-worker",
      },
    ],
    check_scope: [],
    options: ["script"],
    available: true,
  },
  {
    id: "databricks",
    name: "Databricks",
    category: "platform",
    docs: "https://docs.databricks.com/api/workspace/secrets",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Access token",
        fields: [
          {
            name: "token",
            label: "Personal access token",
            sealed: true,
            required: true,
            help: "Settings > Developer > Access tokens.",
          },
        ],
      },
    ],
    config: [
      {
        name: "workspace_url",
        label: "Workspace URL",
        sealed: false,
        required: true,
        pattern: "https://[a-z0-9.-]+\\.(cloud\\.databricks\\.com|azuredatabricks\\.net|gcp\\.databricks\\.com)",
        example: "https://dbc-a1b2c3d4-e5f6.cloud.databricks.com",
      },
    ],
    scope: [
      {
        name: "secret_scope",
        label: "Secret scope",
        sealed: false,
        required: true,
        pattern: "[A-Za-z0-9_.-]{1,128}",
        example: "app",
      },
    ],
    check_scope: [],
    options: ["secret_scope"],
    available: true,
  },
  {
    id: "gitlab",
    name: "GitLab",
    category: "ci",
    docs: "https://docs.gitlab.com/api/project_level_variables/",
    capabilities: {
      import: true,
      sync_out: true,
      delete: true,
      write_only: false,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Access token",
        fields: [
          {
            name: "token",
            label: "Project or personal access token",
            sealed: true,
            required: true,
            help: "Settings > Access tokens, with the api scope and the Maintainer role.",
          },
        ],
      },
      {
        method: "oauth2",
        label: "Sign in with GitLab",
        fields: [{ name: "token", label: "GitLab sign-in", sealed: true, required: true }],
      },
    ],
    config: [
      {
        name: "instance_url",
        label: "GitLab URL",
        sealed: false,
        required: true,
        default: "https://gitlab.com",
        pattern: "https://[A-Za-z0-9.-]+(:[0-9]+)?",
      },
    ],
    scope: [
      {
        name: "project_id",
        label: "Project ID",
        sealed: false,
        required: true,
        pattern: "[0-9]+",
        example: "4815162342",
      },
      {
        name: "environment",
        label: "Environment scope",
        sealed: false,
        required: true,
        default: "*",
      },
    ],
    check_scope: [],
    options: ["project_id"],
    available: true,
  },
  {
    id: "github",
    name: "GitHub",
    category: "ci",
    docs: "https://docs.github.com/en/rest/actions/secrets",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "github-app",
        label: "Install the GitHub App",
        fields: [{ name: "token", label: "GitHub App installation", sealed: true, required: true }],
      },
      {
        method: "api-key",
        label: "Access token",
        fields: [{ name: "token", label: "Fine-grained access token", sealed: true, required: true }],
      },
    ],
    config: [
      {
        name: "api_url",
        label: "GitHub API URL",
        sealed: false,
        required: true,
        default: "https://api.github.com",
      },
    ],
    scope: [
      { name: "owner", label: "Organization or user", sealed: false, required: true, example: "acme" },
      { name: "repository", label: "Repository", sealed: false, required: false, example: "web" },
    ],
    check_scope: ["owner", "repository"],
    options: ["repository"],
    available: true,
  },
  {
    id: "render",
    name: "Render",
    category: "hosting",
    docs: "https://api-docs.render.com/reference/update-env-var",
    capabilities: {
      import: true,
      sync_out: true,
      delete: true,
      write_only: false,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "API key",
        fields: [
          {
            name: "api_key",
            label: "API key",
            sealed: true,
            required: true,
            help: "Account Settings > API Keys in the Render dashboard.",
          },
        ],
      },
    ],
    config: [],
    scope: [
      {
        name: "service_id",
        label: "Service ID",
        sealed: false,
        required: true,
        pattern: "srv-[a-z0-9]+",
        example: "srv-d0abc123xyz",
      },
    ],
    check_scope: [],
    options: ["service_id"],
    available: true,
  },
  {
    id: "supabase",
    name: "Supabase",
    category: "platform",
    docs: "https://supabase.com/docs/reference/api/v1-bulk-create-secrets",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Access token",
        fields: [
          {
            name: "token",
            label: "Personal access token",
            sealed: true,
            required: true,
            help: "Account > Access Tokens in the Supabase dashboard.",
          },
        ],
      },
    ],
    config: [],
    scope: [
      {
        name: "project_ref",
        label: "Project ref",
        sealed: false,
        required: true,
        pattern: "[a-z0-9]{20}",
        example: "abcdefghijklmnopqrst",
      },
    ],
    check_scope: [],
    options: ["project_ref"],
    available: true,
  },
  {
    id: "terraform-cloud",
    name: "HCP Terraform",
    category: "ci",
    docs: "https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspace-variables",
    capabilities: {
      import: false,
      sync_out: true,
      delete: true,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Team or user token",
        fields: [
          {
            name: "token",
            label: "API token",
            sealed: true,
            required: true,
            help: "User Settings > Tokens, or a team token with workspace variable access.",
          },
        ],
      },
    ],
    config: [],
    scope: [
      {
        name: "workspace_id",
        label: "Workspace ID",
        sealed: false,
        required: true,
        pattern: "ws-[A-Za-z0-9]+",
        example: "ws-a1b2c3d4",
      },
    ],
    check_scope: ["workspace_id"],
    options: [],
    available: true,
  },
  {
    id: "vercel",
    name: "Vercel",
    category: "hosting",
    docs: "https://vercel.com/docs/rest-api/reference/endpoints/projects/create-one-or-more-environment-variables",
    capabilities: {
      import: false,
      sync_out: true,
      delete: false,
      write_only: true,
      granularity: ["per-key"],
    },
    auth: [
      {
        method: "api-key",
        label: "Access token",
        fields: [
          {
            name: "token",
            label: "Access token",
            sealed: true,
            required: true,
            help: "Account Settings > Tokens in the Vercel dashboard, scoped to the team.",
          },
        ],
      },
    ],
    config: [
      {
        name: "team_id",
        label: "Team ID",
        sealed: false,
        required: true,
        pattern: "team_[A-Za-z0-9]+",
        example: "team_a1b2c3d4",
        help: "Team Settings > General.",
      },
    ],
    scope: [
      {
        name: "project",
        label: "Project ID or name",
        sealed: false,
        required: true,
        example: "prj_a1b2c3",
      },
      {
        name: "target",
        label: "Environment",
        sealed: false,
        required: true,
        default: "production",
        choices: ["production", "preview", "development"],
      },
    ],
    check_scope: [],
    options: ["project"],
    available: true,
  },
];
