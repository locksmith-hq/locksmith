// Every system Locksmith syncs secrets to, built or planned, for the console's Add connection panel. A built one has a
// manifest in crates/ls-providers/manifests and comes from the API's provider list with its sign-in and settings
// fields; a planned one is listed here so users can see it is coming. Adding a manifest moves an entry from planned to
// built without changing this list.

export type SyncCategory =
  | "Hosting"
  | "CI and source control"
  | "Cloud secret stores"
  | "Secret managers"
  | "Data and infrastructure";

export interface SyncTarget {
  /** The provider id: the manifest's `id` once built. */
  id: string;
  name: string;
  category: SyncCategory;
  /** What a sync writes there, in a few words. */
  what: string;
}

export const SYNC_CATEGORIES: SyncCategory[] = [
  "Hosting",
  "CI and source control",
  "Cloud secret stores",
  "Secret managers",
  "Data and infrastructure",
];

export const SYNC_CATALOG: SyncTarget[] = [
  // Hosting
  { id: "vercel", name: "Vercel", category: "Hosting", what: "Project environment variables" },
  { id: "netlify", name: "Netlify", category: "Hosting", what: "Site environment variables" },
  { id: "render", name: "Render", category: "Hosting", what: "Service environment variables" },
  { id: "railway", name: "Railway", category: "Hosting", what: "Service variables" },
  { id: "fly-io", name: "Fly.io", category: "Hosting", what: "App secrets" },
  { id: "heroku", name: "Heroku", category: "Hosting", what: "Config vars" },
  {
    id: "digitalocean-app-platform",
    name: "DigitalOcean App Platform",
    category: "Hosting",
    what: "App environment variables",
  },
  { id: "cloudflare-workers", name: "Cloudflare Workers", category: "Hosting", what: "Worker secrets" },
  { id: "cloudflare-pages", name: "Cloudflare Pages", category: "Hosting", what: "Project environment variables" },
  { id: "supabase", name: "Supabase", category: "Hosting", what: "Edge Function secrets" },
  { id: "koyeb", name: "Koyeb", category: "Hosting", what: "Service secrets" },
  { id: "northflank", name: "Northflank", category: "Hosting", what: "Secret groups" },
  { id: "laravel-forge", name: "Laravel Forge", category: "Hosting", what: "Site environment file" },
  // CI and source control
  {
    id: "github",
    name: "GitHub",
    category: "CI and source control",
    what: "Actions secrets: repository, environment or organization",
  },
  { id: "gitlab", name: "GitLab", category: "CI and source control", what: "CI/CD variables" },
  { id: "bitbucket", name: "Bitbucket", category: "CI and source control", what: "Pipelines variables" },
  { id: "circleci", name: "CircleCI", category: "CI and source control", what: "Project environment variables" },
  { id: "azure-devops", name: "Azure DevOps", category: "CI and source control", what: "Pipeline variable groups" },
  { id: "travis-ci", name: "Travis CI", category: "CI and source control", what: "Repository environment variables" },
  { id: "teamcity", name: "TeamCity", category: "CI and source control", what: "Project parameters" },
  { id: "buildkite", name: "Buildkite", category: "CI and source control", what: "Cluster secrets" },
  { id: "codefresh", name: "Codefresh", category: "CI and source control", what: "Shared configuration" },
  { id: "octopus-deploy", name: "Octopus Deploy", category: "CI and source control", what: "Project variables" },
  // Cloud secret stores
  { id: "aws-secrets-manager", name: "AWS Secrets Manager", category: "Cloud secret stores", what: "Secrets" },
  {
    id: "aws-parameter-store",
    name: "AWS Parameter Store",
    category: "Cloud secret stores",
    what: "SecureString parameters",
  },
  { id: "gcp-secret-manager", name: "Google Cloud Secret Manager", category: "Cloud secret stores", what: "Secrets" },
  { id: "azure-key-vault", name: "Azure Key Vault", category: "Cloud secret stores", what: "Secrets" },
  {
    id: "azure-app-configuration",
    name: "Azure App Configuration",
    category: "Cloud secret stores",
    what: "Key-values",
  },
  { id: "oci-vault", name: "Oracle Cloud Vault", category: "Cloud secret stores", what: "Secrets" },
  {
    id: "ibm-secrets-manager",
    name: "IBM Cloud Secrets Manager",
    category: "Cloud secret stores",
    what: "Arbitrary secrets",
  },
  // Secret managers
  { id: "hashicorp-vault", name: "HashiCorp Vault", category: "Secret managers", what: "KV secrets" },
  { id: "1password", name: "1Password", category: "Secret managers", what: "Vault items" },
  // Data and infrastructure
  { id: "terraform-cloud", name: "HCP Terraform", category: "Data and infrastructure", what: "Workspace variables" },
  { id: "kubernetes", name: "Kubernetes", category: "Data and infrastructure", what: "Secrets in a namespace" },
  { id: "databricks", name: "Databricks", category: "Data and infrastructure", what: "Secret scopes" },
  { id: "snowflake", name: "Snowflake", category: "Data and infrastructure", what: "Secrets in a schema" },
];

/**
 * The systems most workspaces connect first, in the order Add connection shows them above the full list. Only the
 * ones this build can connect are shown, so a planned one joins the row by itself once its manifest lands.
 */
export const SYNC_MOST_USED: string[] = [
  "github",
  "aws-secrets-manager",
  "vercel",
  "gcp-secret-manager",
  "azure-key-vault",
  "gitlab",
  "netlify",
  "cloudflare-workers",
];
