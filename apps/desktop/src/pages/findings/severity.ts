import { kindOf } from "./kind";
import type { Finding } from "./store";

// The kit's pill has no purple tone.
const PURPLE =
  "border-(--agent-border)! bg-(--agent-weak)! text-(--agent-text)! before:bg-(--agent)! before:shadow-[0_0_0_3px_var(--agent-border)]!";

/** How bad it is when somebody else has the key, by what it opens. The worst first. */
const SEVERITIES = [
  {
    name: "Critical",
    tone: undefined,
    look: PURPLE,
    why: "it opens a cloud account, a database, payments or other keys",
  },
  { name: "High", tone: "danger", look: undefined, why: "it opens a service, code or packages" },
  {
    name: "Medium",
    tone: "warning",
    look: undefined,
    why: "it can only send messages, or its name does not say what it opens",
  },
  { name: "Low", tone: undefined, look: undefined, why: "an ID, a public key or a test key opens little by itself" },
] as const;

type Severity = (typeof SEVERITIES)[number];
const [CRITICAL, HIGH, MEDIUM, LOW] = SEVERITIES;

// The first match counts; a key to a service nobody named here is high.
const RULES: [RegExp, Severity][] = [
  [/-(client|application|app|auth|access-key|access-token)-id$|^razorpay-key-id$/, LOW],
  [/-username$|-(cloud|account|token)-name$/, LOW],
  [/-host$|-(instance|jfrog)-url$|^mapbox-public-|(^|-)(test|sandbox)-/, LOW],
  [/webhook|^hard-coded-(password|secret)$|^secret-file$/, MEDIUM],
  // Keys of one service of a cloud, not of the account.
  [/^(aws-(appsync|amazon-bedrock)|gcp-(api|gemini)|azure-openai)-/, HIGH],
  [/private-key$|-ca-key$|^age-secret-key$/, CRITICAL],
  [/^(aws|azure|gcp|alibaba|digitalocean|ibm-cloud)-|^cloudflare-global-/, CRITICAL],
  [/connection|database|jdbc|odbc|-dbi-|redis|planetscale|^mongodb-|^password-in-url$|^sql-/, CRITICAL],
  [/^(stripe|paypal|square|plaid|razorpay|coinbase|paddle|highnote|adyen|braintree)-/, CRITICAL],
  [
    /^(vault|1password|doppler|okta|auth0)-|-(admin|administrator|root|master)-|^kubernetes-|^key(chain|ring)-/,
    CRITICAL,
  ],
];

export const severityOf = (rule: string): Severity => RULES.find(([r]) => r.test(rule))?.[1] ?? HIGH;

/** Counts from the worst, 0. */
const rank = (f: Finding) => SEVERITIES.indexOf(severityOf(f.rule));
const byFile = (a: Finding, b: Finding) =>
  a.file.localeCompare(b.file, "en", { numeric: true }) || (a.line ?? 0) - (b.line ?? 0);
const byType = (a: Finding, b: Finding) => kindOf(a.rule).localeCompare(kindOf(b.rule), "en");
const surest = (a: Finding, b: Finding) => Number(b.sure) - Number(a.sure);
const worst = (a: Finding, b: Finding) => rank(a) - rank(b);

/** The columns the table sorts by, each with the order it starts in. Equal ones stay the worst and surest first. */
export const SORTS = {
  file: { label: "File path", first: "ascending", by: byFile },
  type: { label: "Type", first: "ascending", by: byType },
  confidence: { label: "Confidence", first: "descending", by: surest },
  severity: { label: "Severity", first: "descending", by: worst },
} as const;

export interface Sort {
  key: keyof typeof SORTS;
  /** The other way round than the column starts in. */
  turned: boolean;
}

export const sorted = (findings: Finding[], { key, turned }: Sort) => {
  const by = SORTS[key].by;
  return [...findings].sort((a, b) => (turned ? by(b, a) : by(a, b)) || worst(a, b) || surest(a, b));
};
