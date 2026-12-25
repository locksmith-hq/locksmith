// The words for what a rule of the scanner finds: `stripe-live-key` is a "Stripe live key".
const WORDS: Record<string, string> = {
  api: "API",
  aws: "AWS",
  gcp: "GCP",
  github: "GitHub",
  gitlab: "GitLab",
  id: "ID",
  json: "JSON",
  jwt: "JWT",
  npm: "npm",
  oauth: "OAuth",
  openai: "OpenAI",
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
