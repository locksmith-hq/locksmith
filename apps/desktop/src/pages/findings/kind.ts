import { Cloud, Database, FileKey2, GitBranch, KeyRound, LockKeyhole, RectangleEllipsis, Webhook } from "lucide-react";

// The words for what a rule of the scanner finds: `stripe-live-key` is a "Stripe live key".
const WORDS: Record<string, string> = {
  api: "API",
  aws: "AWS",
  digitalocean: "DigitalOcean",
  gcp: "GCP",
  github: "GitHub",
  gitlab: "GitLab",
  huggingface: "Hugging Face",
  id: "ID",
  jdbc: "JDBC",
  json: "JSON",
  jwt: "JWT",
  mongodb: "MongoDB",
  npm: "npm",
  oauth: "OAuth",
  odbc: "ODBC",
  openai: "OpenAI",
  php: "PHP",
  postgresql: "PostgreSQL",
  sql: "SQL",
  url: "URL",
};

const OURS: Record<string, string> = {
  "hard-coded-password": "Password",
  "hard-coded-secret": "Secret",
  "password-in-url": "Password in a connection string",
};

export function kindOf(rule: string): string {
  if (OURS[rule]) return OURS[rule];
  const text = rule
    .split("-")
    .map((w) => WORDS[w] ?? w)
    .join(" ");
  // A word written its own way keeps it at the start too.
  return Object.values(WORDS).some((w) => text.startsWith(w)) ? text : text.charAt(0).toUpperCase() + text.slice(1);
}

// The icon says what a key opens, the colour which family it is: a key to a service, code and packages, a database, a
// password, a private key, or a secret nobody can name. The first match counts.
const SERVICE = { color: "text-(--brand-text)", tile: "border-(--brand-border) bg-(--brand-weak)" };
const LOOKS = [
  { rule: /webhook/, icon: Webhook, ...SERVICE },
  { rule: /^(aws|azure|gcp|alibaba|digitalocean|ibm-cloud)-/, icon: Cloud, ...SERVICE },
  {
    rule: /connection|database|mongodb|jdbc|odbc|-dbi-|redis|planetscale|^password-in-url$|^sql-/,
    icon: Database,
    color: "text-(--info-text)",
    tile: "border-(--info-border) bg-(--info-weak)",
  },
  {
    rule: /private-key$|^age-secret-key$/,
    icon: FileKey2,
    color: "text-(--destructive-text)",
    tile: "border-(--destructive-border) bg-(--destructive-weak)",
  },
  {
    rule: /(^|-)c?password/,
    icon: RectangleEllipsis,
    color: "text-(--warning-text)",
    tile: "border-(--warning-border) bg-(--warning-weak)",
  },
  {
    rule: /^(github|gitlab|bitbucket|gitea|npm|pypi|rubygems|nuget|crates-?io|clojars|docker|dockerhub|artifactory)-/,
    icon: GitBranch,
    color: "text-(--live-text)",
    tile: "border-(--live-border) bg-(--live-weak)",
  },
  {
    rule: /^hard-coded-secret$/,
    icon: LockKeyhole,
    color: "text-(--agent-text)",
    tile: "border-(--agent-border) bg-(--agent-weak)",
  },
];

/** The icon of a kind of finding, with its colour and its tile's. */
export const lookOf = (rule: string) => LOOKS.find((l) => l.rule.test(rule)) ?? { icon: KeyRound, ...SERVICE };
