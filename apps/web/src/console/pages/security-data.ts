// Secret scanning (locksmith-roadmap docs/design/secret-scanning.md): the repositories whose CI jobs run `smith scan`,
// what the jobs reported, and what scans leave out. A report has the rule, the file and the line, never the key or the
// code, and which stored secret it is, so there is nothing here to hide. With no control plane the sample rows below answer the same calls.
import type { ScanFinding, ScanSettings, ScanSource } from "@locksmith/control-plane-client";
import { version } from "../../../package.json";
import { DAY, HOUR, NOW, createStore } from "../kit";
import { isLive, send, type remote } from "../live";
import { setting } from "../runtimeSettings";

export type FindingState = "open" | "resolved" | "not_a_secret";
export type Reason = "rotated" | "revoked" | "test_data" | "example" | "wrong_match";
type Confidence = "high" | "medium" | "low";
export type Match = ScanFinding["matches"][number];

export const STATES: [FindingState, string][] = [
  ["open", "Open"],
  ["resolved", "Resolved"],
  ["not_a_secret", "Not a secret"],
];
export const stateLabel = (s: string) => STATES.find(([id]) => id === s)?.[1] ?? s;

/** Why a finding is closed, by the state it goes to: what the list shows, and what the form says of it. */
export const REASONS: Record<Exclude<FindingState, "open">, [Reason, string, string][]> = {
  resolved: [
    ["rotated", "Rotated", "A new key took its place, and this one stopped working."],
    ["revoked", "Revoked", "The key was turned off where it was issued."],
  ],
  not_a_secret: [
    ["test_data", "Test data", "Made up for a test. It opens nothing."],
    ["example", "Example", "A sample in documentation or a template."],
    ["wrong_match", "Wrong match", "The rule matched something that is not a key."],
  ],
};
export const reasonLabel = (r: string) =>
  Object.values(REASONS)
    .flat()
    .find(([id]) => id === r)?.[1] ?? r;

export const CONFIDENCE: Record<Confidence, { label: string; about: string }> = {
  high: { label: "High", about: "Only a real key has this format." },
  medium: { label: "Medium", about: "It looks random and sits beside a name such as password or token." },
  low: { label: "Low", about: "Likely a sample: a weak password, or a file of tests or documentation." },
};
export const confidenceOf = (c: string) => CONFIDENCE[c as Confidence] ?? { label: c, about: "" };

// Words of a rule's id that are not written like ordinary words.
const SPELLED: Record<string, string> = Object.fromEntries(
  (
    "AI API ASP.NET AWS CA CD CI CLI DSN EU GCP HTML IBM ID JDBC JSON JWT KMS NPM NuGet ODBC OpenAI OAuth PHP PyPI " +
    "RDP SCIM SDK SNMP SQL STS TF URL US XML AppSync Asana BitBucket BrowserStack CircleCI ClickHouse ClickUp " +
    "CloudFlare CockroachLabs CodeCov DataDog DeepSeek DigitalOcean DocuSign DroneCI EasyPost ElevenLabs GitHub " +
    "GitLab GoCardless HubSpot HuggingFace HashiCorp InfluxDB JFrog LangChain LangSmith LaunchDarkly LinkedIn " +
    "MailChimp MessageBird MongoDB OpenRouter OpenShift PagerDuty PayPal PlanetScale PostgreSQL PostHog PowerShell " +
    "RapidAPI RubyGems SendGrid SonarQube TeamCity TravisCI VirusTotal WireGuard WooCommerce WorkOS YAML"
  )
    .split(" ")
    .map((w) => [w.toLowerCase(), w]),
);
/** A rule's id as a name: `aws-access-token` is "AWS access token". */
export function ruleName(id: string): string {
  const name = id
    .split("-")
    .map((w) => SPELLED[w] ?? w)
    .join(" ");
  return name.charAt(0).toUpperCase() + name.slice(1);
}

/** Where a stored secret is in the console: the list of its environment. */
export const secretHref = (s: Pick<Match, "project" | "environment">) =>
  `#/secrets/${encodeURIComponent(s.project)}/secrets/${encodeURIComponent(s.environment)}`;

/** Which stored secret a finding is, in a few words. Unset when it is none. */
export function storedAs(f: ScanFinding): { inUse: boolean; text: string } | undefined {
  if (!f.stored) return undefined;
  const inUse = f.stored === "current";
  const [first, ...rest] = f.matches.filter((m) => m.current === inUse);
  // The names of secrets this user may not open are left out by the API.
  const name = first ? `${first.name}${rest.length > 0 ? ` and ${rest.length} more` : ""}` : "a stored secret";
  return { inUse, text: inUse ? `In use: ${name}` : `Old value of ${name}` };
}

export const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

/** The line on GitHub: at the commit that brought the key when the scan read history, else on the default branch. */
export function lineUrl(f: Pick<ScanFinding, "source" | "path" | "line" | "commit">): string {
  const path = f.path.split("/").map(encodeURIComponent).join("/");
  return `https://github.com/${f.source}/blob/${f.commit ?? "HEAD"}/${path}#L${f.line}`;
}

/** `owner/name`, from that or from a repository's address on GitHub. */
export function repositoryIn(text: string): string | undefined {
  const m = /^(?:https:\/\/github\.com\/|git@github\.com:)?([A-Za-z0-9-]{1,39}\/[\w.-]{1,100}?)(?:\.git)?\/?$/.exec(
    text.trim(),
  );
  return m?.[1];
}

/** The first release whose `smith` reports a scan. */
const FIRST = "0.2.0";

/**
 * The workflow that scans a repository, as its file `.github/workflows/secret-scan.yml`. It holds no secret. With
 * `sealKey`, the hash of the workspace's public key, its job sends found keys sealed to that key for comparing.
 */
export function workflowFor(handle: string, sealKey?: string): string {
  const release = version.startsWith("0.1.") ? FIRST : version;
  const url = new URL(setting("VITE_API_URL") || "/", location.origin).href.replace(/\/$/, "");
  return `name: secret-scan
on:
  push:
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: "17 4 * * 1"
permissions:
  contents: read
  id-token: write
jobs:
  secret-scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: locksmith-hq/locksmith/integrations/github-scan@v${release}
        with:
          smith-version: "${release}"
          source: ${handle}
          control-plane-url: ${url}
${sealKey ? `          seal-key-sha256: "${sealKey}"\n` : ""}`;
}

/** Which findings the list shows. Kept outside the page, so coming back from a finding shows the same ones. */
export interface Shown {
  state: FindingState;
  source?: string;
  confidence?: Confidence;
  search: string;
}
export const useShown = createStore<Shown>({ state: "open", search: "" });

// ---- calls: the control plane when the console has one, else the sample rows, changed in place ----

type Api = Pick<
  typeof remote,
  | "listScanSources"
  | "createScanSource"
  | "deleteScanSource"
  | "listScanFindings"
  | "getScanFinding"
  | "decideScanFinding"
  | "getScanSettings"
  | "setScanSettings"
  | "scanSealKeyDigest"
>;

/** One call: the API's answer, or the sample's. Rejects with the message to show. */
export const call = <T>(f: (r: Api) => Promise<T>): Promise<T> => (isLive() ? (send(f) as Promise<T>) : f(sampleApi));

const iso = (at: number) => new Date(at * 1000).toISOString();
const COMMIT = "9c41e7ab03d25f6c81e94b7d20a6f3518ce7d942";

const source = (n: number, name: string, reported?: number): Omit<ScanSource, "open_findings"> => ({
  id: `scs_${n}`,
  name,
  handle: `lscan_sample${n}`,
  created_at: iso(NOW - 30 * DAY),
  ...(reported === undefined ? {} : { last_report_at: iso(NOW - reported), last_commit: COMMIT }),
});
const finding = (
  n: number,
  from: number,
  rule: string,
  at: string,
  confidence: Confidence,
  ago: number,
  more: Partial<ScanFinding> = {},
): Omit<ScanFinding, "source"> => ({
  id: `fnd_${n}`,
  source_id: `scs_${from}`,
  rule,
  path: at.split(":")[0]!,
  line: Number(at.split(":")[1]),
  places: 1,
  confidence,
  matches: [],
  state: "open",
  first_seen_at: iso(NOW - ago),
  last_seen_at: iso(NOW - 2 * HOUR),
  ...more,
});
const stored = (name: string, project: string, environment: string, current: boolean, version: number): Match => ({
  secret_id: `sec_${name}`,
  name,
  project_id: `prj_${project}`,
  project,
  environment_id: `env_${environment}`,
  environment,
  current,
  version,
});

const rows = {
  sources: [
    source(1, "acme/acme-api", 2 * HOUR),
    source(2, "acme/acme-web", 5 * HOUR),
    source(3, "acme/billing", 2 * HOUR),
    source(4, "acme/infra", 9 * HOUR),
    source(5, "acme/mobile"),
  ],
  findings: [
    finding(1, 1, "postgres-connection-string", "scripts/seed.ts:14", "medium", 3 * HOUR),
    finding(2, 3, "stripe-live-key", "src/charge.ts:42", "high", 2 * DAY, {
      commit: COMMIT,
      places: 3,
      stored: "current",
      matches: [stored("STRIPE_SECRET_KEY", "billing", "production", true, 4)],
    }),
    finding(3, 4, "aws-access-key-id", "terraform/prod/main.tf:18", "high", 5 * DAY, {
      commit: COMMIT,
      stored: "old",
      matches: [stored("AWS_ACCESS_KEY_ID", "infra", "production", false, 2)],
    }),
    finding(4, 1, "hard-coded-secret", "src/lib/webhooks.ts:9", "medium", 6 * DAY),
    finding(5, 4, "private-key", "scripts/bootstrap.sh:7", "high", 9 * DAY, { places: 2 }),
    finding(6, 2, "hard-coded-password", "tests/login.test.ts:31", "low", 12 * DAY),
    finding(7, 1, "github-token", ".github/deploy.sh:3", "high", 20 * DAY, {
      state: "resolved",
      reason: "rotated",
      decided_by: "ravi@acme.example",
      decided_at: iso(NOW - 19 * DAY),
    }),
    finding(8, 2, "google-api-key", "src/config.ts:12", "high", 25 * DAY, {
      state: "not_a_secret",
      reason: "wrong_match",
      decided_by: "lea@acme.example",
      decided_at: iso(NOW - 24 * DAY),
    }),
  ],
  settings: {
    rules_off: ["ipstack-api-key"],
    ignore_paths: ["tests/fixtures/**", "*.snap"],
    match_stored: true,
  } as ScanSettings,
};
let made = rows.sources.length;

const nameOf = (id: string) => rows.sources.find((s) => s.id === id)?.name ?? "";
const full = (f: (typeof rows.findings)[number]): ScanFinding => ({ ...f, source: nameOf(f.source_id) });
const counted = (s: (typeof rows.sources)[number]): ScanSource => ({
  ...s,
  open_findings: rows.findings.filter((f) => f.source_id === s.id && f.state === "open").length,
});
const gone = () => Promise.reject(Object.assign(new Error("Not found"), { status: 404 }));

const sampleApi: Api = {
  listScanSources: async () => rows.sources.map(counted).sort((a, b) => a.name.localeCompare(b.name)),
  createScanSource: async (name) => {
    if (rows.sources.some((s) => s.name.toLowerCase() === name.toLowerCase()))
      throw new Error("This repository is already scanned");
    const s = source(++made, name);
    rows.sources.push(s);
    return counted(s);
  },
  deleteScanSource: async (id) => {
    rows.sources = rows.sources.filter((s) => s.id !== id);
    rows.findings = rows.findings.filter((f) => f.source_id !== id);
  },
  listScanFindings: async (q) => {
    const text = q.search?.trim().toLowerCase() ?? "";
    return {
      items: rows.findings
        .map(full)
        .filter(
          (f) =>
            (!q.state || f.state === q.state) &&
            (!q.source_id || f.source_id === q.source_id) &&
            (!q.confidence || f.confidence === q.confidence) &&
            (f.path.toLowerCase().includes(text) ||
              f.rule.includes(text) ||
              f.rule.replaceAll("-", " ").includes(text)),
        ),
      next: null,
    };
  },
  getScanFinding: async (id) => {
    const f = rows.findings.find((x) => x.id === id);
    return f ? full(f) : gone();
  },
  decideScanFinding: async (id, body) => {
    const f = rows.findings.find((x) => x.id === id);
    if (!f) return gone();
    f.state = body.state;
    f.reason = body.reason ?? undefined;
    f.decided_by = "tomer@acme.example";
    f.decided_at = new Date().toISOString();
    return full(f);
  },
  scanSealKeyDigest: async () => "5e".repeat(32),
  getScanSettings: async () => ({ ...rows.settings }),
  setScanSettings: async (body) => (rows.settings = body),
};
