// Secret-shape scrubbing for everything the browser reports (the design's redaction layer 6). The browser shows
// decrypted values that no pattern can recognise, so this is a second line: Session Replay's masking and blocked
// secret fields come first. What it catches here is a credential that ends up in an error message, a breadcrumb, a URL
// or an attribute: auth headers, JWTs, PEM blocks, cloud and Git provider keys, Locksmith's own tokens, every key prefix
// in the service catalog, URL userinfo, and the query string and fragment of every URL (share links carry their key
// after `#`, invite and reset links carry tokens).

import { CATALOG } from "@locksmith/service-catalog";

/** What a scrubbed secret becomes. */
export const REDACTED = "[REDACTED]";

/**
 * Locksmith's own token prefixes: enrollment secrets (`lse_`, services/control-plane/src/enrollment.rs), workload
 * handles (`lsw_`, ls-oidc-verify), proxy tokens (`lsk_`, ls-proxy), OAuth authorization codes (`lsac_`,
 * oauth_clients.rs), short-lived gateway credentials (`lsst_`, gateway short_lived.rs), machine tokens (`lsm_`),
 * Kubernetes cluster tokens (`lskc_`, services/server/src/kubernetes_operator.rs) and API keys of users (`lsuk_`) and
 * service accounts (`lssk_`, services/control-plane/src/api_keys.rs).
 */
const LOCKSMITH_PREFIXES = ["lse_", "lsw_", "lsk_", "lsac_", "lsst_", "lsm_", "lskc_", "lsuk_", "lssk_"] as const;

/** Prefixes from well-known providers that are not (yet) in the service catalog. */
const PROVIDER_PREFIXES = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxa-", "xoxb-", "xoxp-"];
const PROVIDER_PREFIXES_2 = ["xoxe-", "xoxs-", "xoxr-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "npm_"];

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Every prefix, longest first so `sk-ant-` wins over `sk-` (the replacement is the same, but the match is whole). */
const prefixes = [
  ...new Set([
    ...LOCKSMITH_PREFIXES,
    ...PROVIDER_PREFIXES,
    ...PROVIDER_PREFIXES_2,
    ...CATALOG.flatMap((s) => s.prefixes),
  ]),
].sort((a, b) => b.length - a.length);

/**
 * A prefix followed by a token body. Short prefixes (`re_`, `sk-`, `SG.`) need a longer body, so an ordinary word or
 * CSS class is not taken for a key. The lookbehind keeps `xre_...` or `task-...` from matching mid-word.
 */
const PREFIXED = new RegExp(
  `(?<![A-Za-z0-9])(?:${prefixes.map((p) => `${escape(p)}[A-Za-z0-9_\\-.=+/]{${p.length <= 3 ? 20 : 12},}`).join("|")})`,
  "g",
);

const keepLabel = (_m: string, label: string, sep: string) => `${label}${sep}${REDACTED}`;

/** Shapes that are secret whatever their prefix, each with what it becomes. A PEM block or auth header goes first. */
const SHAPES: [RegExp, (match: string, ...groups: string[]) => string][] = [
  // PEM blocks: private keys and anything else armoured.
  [/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g, () => `-----BEGIN ${REDACTED}-----`],
  // Authorization header values. The scheme stays, so the event still says what kind it was. A Basic value must look
  // like base64 (a digit, `+`, `/` or `=`), so "Basic information" in a sentence is left alone.
  [/\b(Bearer)\s+[A-Za-z0-9\-._~+/]{8,}=*/gi, (_m, scheme) => `${scheme} ${REDACTED}`],
  [/\b(Basic)\s+(?=[A-Za-z0-9+/]*[0-9+/=])[A-Za-z0-9+/]{8,}=*/gi, (_m, scheme) => `${scheme} ${REDACTED}`],
  // JWTs (and JWS/JWE): a base64url header that starts with `{"`, then at least one more dotted part.
  [/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?/g, () => REDACTED],
  // AWS access key ids, long-lived and temporary.
  [/\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, () => REDACTED],
  // AWS secret keys and session tokens, when they come labelled.
  [
    /(aws_secret_access_key|secretAccessKey|aws_session_token|sessionToken)(["']?\s*[:=]\s*["']?)[A-Za-z0-9/+=]{16,}/gi,
    keepLabel,
  ],
  // A labelled secret in text: `password=...`, `"token": "..."`, `api_key: ...`. The label and separator stay.
  [
    /\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|authorization|dsn)(["']?\s*[:=]\s*["']?)[^\s"'&,;}]{6,}/gi,
    keepLabel,
  ],
  [PREFIXED, () => REDACTED],
];

/** Console routes whose fragment carries a key or token: `#/s/<key>`, `#/reset/<token>`, `#/invite/..`, `#/setup/..`. */
const TOKEN_ROUTE = /#\/(s|reset|invite|setup)\/[A-Za-z0-9_-]+/g;

/** An absolute URL in running text: its userinfo, query string and fragment are dropped. */
const URL_IN_TEXT = /\b([a-z][a-z0-9+.-]*:\/\/)(?:[^\s/?#@"'<>\\]*@)?([^\s?#"'<>\\]*)(?:[?#][^\s"'<>\\)]*)?/gi;
/** A relative path with a query or fragment in running text (`GET /v1/x?cursor=...`): the path stays. */
const PATH_IN_TEXT = /(^|[\s("'=])(\/[A-Za-z0-9._~%!$&*+,;=:@/-]*)[?#][^\s"'<>\\)]*/g;

/** Replaces every secret shape in `text`. Text with none comes back unchanged (the same string). */
export function scrubText(text: string): string {
  let out = text
    .replace(TOKEN_ROUTE, (_m, route: string) => `#/${route}/${REDACTED}`)
    .replace(URL_IN_TEXT, "$1$2")
    .replace(PATH_IN_TEXT, "$1$2");
  for (const [shape, to] of SHAPES) out = out.replace(shape, to as (m: string, ...rest: unknown[]) => string);
  return out;
}

/**
 * A URL without its query string, fragment and userinfo: `https://app/x?t=1#/s/key` becomes `https://app/x`, a
 * relative `/v1/x?y` becomes `/v1/x` and a bare `#/s/key` becomes empty. Anything else is scrubbed as text.
 */
export function stripUrl(url: string): string {
  const cut = url.search(/[?#]/);
  const base = cut === -1 ? url : url.slice(0, cut);
  return scrubText(base.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]*@/i, "$1"));
}

/** Field names whose value is a URL, wherever they are in an event, breadcrumb, span or replay frame. */
const URL_KEYS = new Set(["url", "from", "to", "href", "referer", "referrer", "http.url", "url.full", "url.path"]);
/** Field names that only ever carry a URL's secret parts: dropped outright. */
const DROP_KEYS = new Set(["query_string", "http.query", "http.fragment", "url.query", "url.fragment", "cookies"]);
/** Field names whose value is never sent, after the design's deny list (field names, not shapes). */
const DENY_KEY =
  /(^|[^a-z])(pass(word|wd)?|secret|token|authorization|cookie|plaintext|dsn|private|seed|otp|api_key|access_key)([^a-z]|$)/i;

/** True for a field name on the deny list; camelCase counts as words too (`accessToken`, `apiKey`). */
const denied = (key: string) =>
  !SAFE_KEYS.has(key) && DENY_KEY.test(key.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/-/g, "_"));

/** Only plain records and arrays are walked: typed arrays, dates and class instances are left to the caller. */
function walkable(v: unknown): v is Record<string, unknown> | unknown[] {
  if (v === null || typeof v !== "object") return false;
  if (Array.isArray(v)) return true;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** A string field: a URL field loses its query and fragment, a deny-listed one its value, any other is scrubbed. */
function scrubField(value: string, key?: string): string {
  if (key !== undefined && URL_KEYS.has(key)) return stripUrl(value);
  if (key !== undefined && denied(key)) return REDACTED;
  return scrubText(value);
}

/**
 * Scrubs every string in a value (an event, a span, a breadcrumb, a replay snapshot), in place, and returns it. URL
 * fields lose their query and fragment, deny-listed fields lose their value, query-only fields are dropped, and every
 * other string is scrubbed as text. The walk has no depth limit (a replay's DOM snapshot nests two levels per element)
 * and keeps no stack of calls, and a value seen twice (a cycle) is walked once.
 */
export function scrubDeep<T>(value: T, key?: string): T {
  if (typeof value === "string") return scrubField(value, key) as T;
  if (!walkable(value)) return value;
  const seen = new WeakSet<object>();
  const todo: (Record<string, unknown> | unknown[])[] = [value];
  for (let node = todo.pop(); node !== undefined; node = todo.pop()) {
    if (seen.has(node)) continue;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const v: unknown = node[i];
        if (typeof v === "string") node[i] = scrubText(v);
        else if (walkable(v)) todo.push(v);
      }
      continue;
    }
    for (const k of Object.keys(node)) {
      if (DROP_KEYS.has(k)) {
        delete node[k];
        continue;
      }
      const v = node[k];
      if (typeof v === "string") node[k] = scrubField(v, k);
      else if (walkable(v)) todo.push(v);
    }
  }
  return value;
}

/** Field names that look deny-listed but carry Sentry's own ids or counts, never a secret. */
const SAFE_KEYS = new Set([
  "trace_id",
  "span_id",
  "parent_span_id",
  "segment_id",
  "replay_id",
  "event_id",
  "sentry.segment.id",
  "ls.session_id",
  "session_id",
  "sid",
  "token_count",
]);
