// Sample activity.
import type { Event, Outcome } from "./types";
import { NOW } from "../time";
import { d, h, m } from "./units";

const hex = (i: number) => ((0x9e3779b1 * (i + 7)) >>> 0).toString(16).padStart(8, "0");
const e = (i: number, ago: number, label: string, target: string, actor: string, outcome: Outcome = "ok"): Event => ({
  seq: 18420 - i,
  at: NOW - ago,
  label,
  target,
  actor,
  outcome,
  digest: hex(i),
});

export const events: Event[] = [
  e(0, 40, "Secret used", "acme-api/production/OPENAI_API_KEY → api.openai.com", "claude-laptop"),
  e(1, 2 * m, "Secret used", "acme-api/production/STRIPE_SECRET_KEY → api.stripe.com", "claude-laptop"),
  e(2, 2 * m + 20, "Session started", "se_8f2a1c04Kd3xQm", "claude-laptop"),
  e(3, 3 * m, "Secret used", "acme-api/production/GITHUB_DEPLOY_TOKEN → api.github.com", "ci-deploy"),
  e(4, 4 * m, "Blocked", "acme-api/production/SENTRY_AUTH_TOKEN, no grant", "ci-deploy", "denied"),
  e(5, 6 * m, "Secret used", "billing/production/STRIPE_SECRET_KEY → api.stripe.com", "codex-billing"),
  e(
    6,
    9 * m,
    "Redaction failed",
    "billing/production/TAX_API_KEY, response withheld",
    "codex-billing",
    "redaction_failed",
  ),
  e(7, 31 * m, "Access granted", "acme-api/production/STRIPE_SECRET_KEY to claude-laptop, 6h", "tomer"),
  e(8, 44 * m, "Session revoked", "se_1b22f0c9Jt4uNe", "dana"),
  e(
    9,
    45 * m,
    "Blocked",
    "billing/staging/STRIPE_SECRET_KEY → pastebin.example, host not allowed",
    "codex-billing",
    "denied",
  ),
  e(10, 5 * h, "Secret used", "acme-api/production/OPENAI_API_KEY → api.openai.com", "review-bot"),
  e(11, 1 * d, "Version added", "billing/production/STRIPE_SECRET_KEY v6", "dana"),
  e(12, 2 * d, "Agent enrolled", "review-bot", "tomer"),
  e(13, 3 * d, "Version added", "acme-api/production/OPENAI_API_KEY v7", "tomer"),
];
