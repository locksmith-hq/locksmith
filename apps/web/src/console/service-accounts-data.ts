// What the Service accounts page reads and changes: the API's answer, or on sample data a list kept in this tab. With
// it, the rules of a trust, checked here so a mistake shows on its field (the API checks them again), and the lines a
// job needs to sign in.
import type { ServiceAccount, ServiceAccountTrust, Trusted } from "@locksmith/control-plane-client";
import { isLive, send, type AccountAccess, type GiveAccountAccess } from "./live";

export type { AccountAccess, GiveAccountAccess, ServiceAccount, ServiceAccountTrust, Trusted };

/** The platforms a new trust can name. */
export const PLATFORMS = [
  ["github", "GitHub Actions"],
  ["gitlab", "GitLab CI/CD"],
  ["hcp_terraform", "HCP Terraform"],
  ["oidc", "Other OIDC issuer"],
] as const;
export type Platform = (typeof PLATFORMS)[number][0];
export const platformName = (p: Trusted["platform"]) => PLATFORMS.find(([id]) => id === p)![1];

/** What the trust form holds, by field. */
export interface TrustFields {
  /** Empty until chosen: an account belongs to no platform, so none is assumed. */
  platform: Platform | "";
  repository: string;
  repositoryId: string;
  projectId: string;
  environment: string;
  branch: string;
  issuer: string;
  subject: string;
  organizationId: string;
  workspaceId: string;
  /** `plan` or `apply`: a trust is for one of them. */
  runPhase: string;
}
export const NO_TRUST: TrustFields = {
  platform: "",
  repository: "",
  repositoryId: "",
  projectId: "",
  environment: "",
  branch: "",
  issuer: "",
  subject: "",
  organizationId: "",
  workspaceId: "",
  runPhase: "",
};

const NUMBER = /^\d{1,20}$/;
const https = (s: string) => {
  try {
    return new URL(s).protocol === "https:";
  } catch {
    return false;
  }
};

/** What is wrong with each field; empty when the trust can be sent. */
export function trustProblems(f: TrustFields): Partial<Record<keyof TrustFields, string>> {
  const out: Partial<Record<keyof TrustFields, string>> = {};
  const exact = (k: keyof TrustFields) => {
    if (f[k].includes("*")) out[k] = "Enter one exact value, without *.";
  };
  if (!f.platform) return { platform: "Choose where the job runs." };
  if (f.platform === "oidc") {
    if (!https(f.issuer.trim())) out.issuer = "Enter the issuer's https:// address.";
    if (!f.subject.trim()) out.subject = "Enter the exact sub claim of the token.";
    exact("subject");
    return out;
  }
  if (f.platform === "hcp_terraform") {
    if (!/^org-[A-Za-z0-9]+$/.test(f.organizationId.trim())) out.organizationId = "Enter the ID that starts with org-.";
    if (!/^ws-[A-Za-z0-9]+$/.test(f.workspaceId.trim())) out.workspaceId = "Enter the ID that starts with ws-.";
    if (!f.runPhase) out.runPhase = "Choose plan or apply.";
    if (f.issuer.trim() && !https(f.issuer.trim())) out.issuer = "Enter an https:// address.";
    return out;
  }
  if (f.platform === "github") {
    if (!/^[^/\s]+\/[^/\s]+$/.test(f.repository.trim())) out.repository = "Enter it as owner/name.";
    exact("repository");
    if (!NUMBER.test(f.repositoryId.trim())) out.repositoryId = "Enter the repository's number.";
  } else {
    if (!NUMBER.test(f.projectId.trim())) out.projectId = "Enter the project's number.";
    if (f.issuer.trim() && !https(f.issuer.trim())) out.issuer = "Enter an https:// address.";
  }
  if (!f.environment.trim() && !f.branch.trim())
    out.environment = "Enter an environment, a branch or both. Otherwise anyone who can push any branch could sign in.";
  if (f.branch.trim().startsWith("refs/")) out.branch = "Enter the branch's name, such as main.";
  exact("environment");
  exact("branch");
  return out;
}

/** The trust as the API takes it. */
export function trustedOf(f: TrustFields): Trusted {
  const v = (k: keyof TrustFields) => f[k].trim();
  const place = { environment: v("environment") || null, branch: v("branch") || null };
  if (f.platform === "github")
    return { platform: "github", repository: v("repository"), repository_id: v("repositoryId"), ...place };
  if (f.platform === "gitlab")
    return { platform: "gitlab", project_id: v("projectId"), issuer: v("issuer") || null, ...place };
  if (f.platform === "hcp_terraform")
    return {
      platform: "hcp_terraform",
      organization_id: v("organizationId"),
      workspace_id: v("workspaceId"),
      run_phase: f.runPhase === "apply" ? "apply" : "plan",
      issuer: v("issuer") || null,
    };
  return { platform: "oidc", issuer: v("issuer"), subject: v("subject") };
}

/** A trust in one line: which repository, project, workspace or subject. */
export function trustedName(t: Trusted): string {
  if (t.platform === "github") return t.repository;
  if (t.platform === "gitlab") return `Project ${t.project_id}`;
  if (t.platform === "hcp_terraform") return `${t.workspace_id} (${t.run_phase})`;
  return t.subject;
}
/** Where in it the job must run; for another issuer, whose tokens they are. */
export function trustedPlace(t: Trusted): string {
  if (t.platform === "hcp_terraform") return t.organization_id;
  if (t.platform === "oidc") return t.issuer;
  return [t.environment && `Environment ${t.environment}`, t.branch && `Branch ${t.branch}`].filter(Boolean).join(", ");
}

/**
 * Whether a job let in by `t` may read a production secret, as the API decides it: on GitHub only a job in a GitHub
 * environment, because that is where a user can be asked first.
 */
export const readsProduction = (t: Trusted): boolean => t.platform !== "github" || !!t.environment;

/** One word of a shell command. */
const word = (s: string) => (/^[\w./:@-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`);
/** One YAML value on one line. */
const yaml = (s: string) =>
  /^[A-Za-z][\w./-]*$/.test(s) && !/^(true|false|yes|no|on|off|null|y|n)$/i.test(s) ? s : JSON.stringify(s);

/** What the job needs to sign in through `trust` and run a command with the secrets. */
export function setupLines(
  trust: Pick<ServiceAccountTrust, "handle" | "audience" | "trusted">,
  where: { project: string; env: string } | undefined,
): { language: "yaml" | "bash" | "hcl"; text: string } {
  const run = `smith run --server --project ${word(where?.project ?? "PROJECT")} --env ${word(where?.env ?? "ENVIRONMENT")} -- ./deploy.sh`;
  // The job must call the address its token is made for.
  const url = trust.audience.replace(/\/v1\/oauth$/, "");
  const t = trust.trusted;
  if (t.platform === "github")
    return {
      language: "yaml",
      text: [
        "jobs:",
        "  deploy:",
        "    runs-on: ubuntu-24.04",
        ...(t.environment ? [`    environment: ${yaml(t.environment)}`] : []),
        "    permissions:",
        "      contents: read",
        "      id-token: write",
        "    steps:",
        "      - uses: actions/checkout@<commit-sha>",
        "      - uses: locksmith-hq/locksmith/integrations/github-action@<commit-sha>",
        "        with:",
        '          smith-version: "<version>"',
        `          trust: ${trust.handle}`,
        `          control-plane-url: ${url}`,
        "      - run: |",
        `          ${run}`,
      ].join("\n"),
    };
  if (t.platform === "gitlab")
    return {
      language: "yaml",
      text: [
        "deploy:",
        ...(t.environment ? [`  environment: ${yaml(t.environment)}`] : []),
        "  id_tokens:",
        "    LOCKSMITH_IDENTITY_TOKEN:",
        `      aud: ${trust.audience}`,
        "  variables:",
        `    LOCKSMITH_CONTROL_PLANE_URL: ${url}`,
        `    LOCKSMITH_TRUST: ${trust.handle}`,
        "  script:",
        "    - |",
        `      ${run}`,
      ].join("\n"),
    };
  if (t.platform === "hcp_terraform")
    return {
      language: "hcl",
      text: [
        'provider "locksmith" {',
        `  address     = ${JSON.stringify(url)}`,
        `  ${t.run_phase === "plan" ? "plan_trust " : "apply_trust"} = "${trust.handle}"`,
        `  # ${t.run_phase === "plan" ? "apply_trust = the trust you add for apply" : "plan_trust  = the trust you add for plan"}`,
        "}",
      ].join("\n"),
    };
  return {
    language: "bash",
    text: [
      `export LOCKSMITH_CONTROL_PLANE_URL=${word(url)}`,
      `export LOCKSMITH_TRUST=${trust.handle}`,
      `# A token for the audience ${trust.audience}`,
      "export LOCKSMITH_IDENTITY_TOKEN_FILE=/path/to/token",
      run,
    ].join("\n"),
  };
}

/** A repository a GitHub connection reaches, with the number a trust pins. */
export interface Repository {
  id: string;
  name: string;
  connectionId: string;
}

/** What the workspace's GitHub connections (the GitHub App's installations, or a token) can list. No value is read. */
export const github = {
  /** Every repository, once, by name. A connection that cannot list adds none: the names can always be typed. */
  async repositories(): Promise<Repository[]> {
    const all = (await send((r) => r.listWorkspaceConnections())) ?? [];
    // Only github.com signs the tokens a GitHub trust accepts, so an Enterprise Server's repositories are left out.
    const ours = all.filter(
      (c) => c.provider === "github" && /^(https:\/\/api\.github\.com\/?)?$/.test(c.config.api_url ?? ""),
    );
    const lists = await Promise.allSettled(
      ours.map(async (c) =>
        ((await send((r) => r.connectionOptions(c.id, "repository_id"))) ?? []).map((o) => ({
          ...o,
          connectionId: c.id,
        })),
      ),
    );
    const byId = new Map(lists.flatMap((l) => (l.status === "fulfilled" ? l.value : [])).map((r) => [r.id, r]));
    return [...byId.values()].sort((a, b) => a.name.localeCompare(b.name));
  },
  async environments(repo: Repository): Promise<string[]> {
    const all = await send((r) => r.connectionOptions(repo.connectionId, "environment", repo.name));
    return (all ?? []).map((e) => e.name);
  },
};

/* ---- sample data, for the console without an API ---- */

const DAY = 86_400_000;
const at = (ms: number) => new Date(Date.now() + ms).toISOString();
interface Sample {
  account: ServiceAccount;
  trusts: ServiceAccountTrust[];
  access: AccountAccess[];
}
const AUDIENCE = "https://locksmith.example.com/v1/oauth";
let made = 0;
const newId = (prefix: string) => `${prefix}_sample${++made}`;
const sampleTrust = (trusted: Trusted, last_used_at: string | null = null): ServiceAccountTrust => ({
  id: newId("sat"),
  handle: newId("lst"),
  issuer: "issuer" in trusted && trusted.issuer ? trusted.issuer : "https://token.actions.githubusercontent.com",
  audience: AUDIENCE,
  created_at: at(-20 * DAY),
  last_used_at,
  trusted,
});
let samples: Sample[] | undefined;
const sample = () =>
  (samples ??= [
    {
      account: {
        id: "svc_shop",
        name: "acme-api deploy",
        created_at: at(-20 * DAY),
        last_used_at: at(-DAY / 12),
        paused_at: null,
      },
      trusts: [
        sampleTrust(
          {
            platform: "github",
            repository: "acme/api",
            repository_id: "712345678",
            environment: "production",
            branch: "main",
          },
          at(-DAY / 12),
        ),
      ],
      access: [
        {
          id: "sag_sample",
          project: "acme-api",
          env: "production",
          secretId: null,
          includesRestricted: false,
          active: true,
          expiresAt: at(160 * DAY),
        },
      ],
    },
    {
      account: {
        id: "svc_nightly",
        name: "nightly report",
        created_at: at(-60 * DAY),
        last_used_at: null,
        paused_at: at(-2 * DAY),
      },
      trusts: [],
      access: [],
    },
  ]);
const one = (id: string): Sample => {
  const s = sample().find((x) => x.account.id === id);
  if (!s) throw new Error("This service account is gone.");
  return s;
};
type Remote = Parameters<Parameters<typeof send>[0]>[0];
/** The API's answer, or on sample data what `without` does. */
async function ask<T>(call: (r: Remote) => Promise<T>, without: () => T): Promise<T> {
  return isLive() ? ((await send(call)) as T) : without();
}

export const accounts = {
  list: () =>
    ask(
      (r) => r.serviceAccounts(),
      () => sample().map((s) => s.account),
    ),
  create: (name: string) =>
    ask(
      (r) => r.createServiceAccount(name),
      () => {
        const account: ServiceAccount = {
          id: newId("svc"),
          name,
          created_at: at(0),
          last_used_at: null,
          paused_at: null,
        };
        sample().push({ account, trusts: [], access: [] });
        return account;
      },
    ),
  rename: (id: string, name: string) =>
    ask(
      (r) => r.renameServiceAccount(id, name),
      () => (one(id).account = { ...one(id).account, name }),
    ),
  pause: (id: string, paused: boolean) =>
    ask(
      (r) => r.pauseServiceAccount(id, paused),
      () => (one(id).account = { ...one(id).account, paused_at: paused ? at(0) : null }),
    ),
  remove: (id: string) =>
    ask(
      (r) => r.deleteServiceAccount(id),
      () => {
        samples = sample().filter((s) => s.account.id !== id);
      },
    ),
  trusts: (id: string) =>
    ask(
      (r) => r.serviceAccountTrusts(id),
      () => one(id).trusts,
    ),
  addTrust: (id: string, trusted: Trusted) =>
    ask(
      (r) => r.addServiceAccountTrust(id, trusted),
      () => {
        const t = sampleTrust(trusted);
        one(id).trusts = [...one(id).trusts, t];
        return t;
      },
    ),
  removeTrust: (id: string, trustId: string) =>
    ask(
      (r) => r.removeServiceAccountTrust(id, trustId),
      () => {
        one(id).trusts = one(id).trusts.filter((t) => t.id !== trustId);
      },
    ),
  access: (id: string) =>
    ask(
      (r) => r.serviceAccountAccess(id),
      () => one(id).access,
    ),
  give: (id: string, give: GiveAccountAccess) =>
    ask(
      (r) => r.giveServiceAccountAccess(id, give),
      () => {
        const g = { ...give, id: newId("sag"), active: true, expiresAt: give.expiresAt ?? at(180 * DAY) };
        const same = (x: AccountAccess) => x.project === g.project && x.env === g.env && x.secretId === g.secretId;
        one(id).access = [...one(id).access.filter((x) => !same(x)), g];
        return g;
      },
    ),
  removeAccess: (id: string, accessId: string) =>
    ask(
      (r) => r.removeServiceAccountAccess(id, accessId),
      () => {
        one(id).access = one(id).access.filter((g) => g.id !== accessId);
      },
    ),
};
