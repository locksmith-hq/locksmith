// Certificates: the authorities and certificates the console shows, read from the control plane (`/v1/pki`) when the
// console is connected to one, and from the sample rows below otherwise. The rows keep the API's own shape, so the
// pages draw the same thing either way. Pure helpers (status, chain, filters, counts) are exported for the tests.
import { localDay } from "../time";
import { live } from "../paid";
import { createStore, DAY, NOW } from "../kit";

/** An authority as `GET /v1/pki/authorities` answers it. */
export interface Authority {
  id: string;
  name: string;
  /** `root`, `intermediate` or `external` (an outside root certifies it). */
  kind: "root" | "intermediate" | "external";
  algorithm: string;
  post_quantum: boolean;
  /** `pending` (an external authority waiting for its certificate), `active` or `disabled`. */
  status: "pending" | "active" | "disabled";
  subject: string;
  parent_id?: string | null;
  path_len?: number | null;
  permitted_dns: string[];
  excluded_dns: string[];
  crl_url?: string | null;
  not_before?: string | null;
  not_after?: string | null;
  fingerprint?: string | null;
  certificate_pem?: string | null;
  request_pem?: string | null;
  revoked_at?: string | null;
  revocation_reason?: string | null;
  created_at: string;
}

interface Names {
  dns?: string[];
  ip?: string[];
  email?: string[];
  uri?: string[];
}

/** A certificate as `GET /v1/pki/certificates` answers it. */
export interface Certificate {
  id: string;
  ca_id: string;
  serial: string;
  /** `server`, `client` or `server_client`. */
  profile: string;
  subject: string;
  common_name?: string | null;
  names: Names;
  key_type: string;
  post_quantum: boolean;
  not_before: string;
  not_after: string;
  fingerprint: string;
  /** `active`, `expired` or `revoked`. */
  state: "active" | "expired" | "revoked";
  revoked_at?: string | null;
  revocation_reason?: string | null;
  certificate_pem: string;
  chain_pem: string;
  created_at: string;
}

export interface NewAuthority {
  name: string;
  subject: { common_name: string; organization?: string; country?: string };
  algorithm?: string;
  parent_id?: string;
  validity_days?: number;
  path_len?: number;
  permitted_dns?: string[];
  excluded_dns?: string[];
  crl_url?: string;
}

export interface NewCertificate {
  csr: string;
  profile?: string;
  validity_days?: number;
  names?: Names;
}

// What the API takes, with the console's words for each.
export const ALGORITHMS: [id: string, label: string, note: string][] = [
  ["ml-dsa-65", "ML-DSA-65", "The default: strong, with signatures small enough for TLS."],
  ["ml-dsa-87", "ML-DSA-87", "The strongest level. A good fit for a root that lasts years."],
  ["ml-dsa-44", "ML-DSA-44", "The smallest signatures, for short-lived certificates."],
  [
    "ml-dsa-65+ecdsa-p256",
    "ML-DSA-65 + ECDSA P-256",
    "Two signatures in one, still checkable by software that only knows ECDSA.",
  ],
  ["ecdsa-p256", "ECDSA P-256", "An older algorithm. Only for devices that cannot check anything newer."],
];
export const PROFILES: [id: string, label: string][] = [
  ["server", "TLS server"],
  ["client", "mTLS client"],
  ["server_client", "Server and client"],
];
export const REASONS: [id: string, label: string][] = [
  ["unspecified", "No reason given"],
  ["key_compromise", "Its key was exposed"],
  ["superseded", "Replaced by a new certificate"],
  ["cessation_of_operation", "No longer used"],
  ["affiliation_changed", "Owner changed"],
  ["privilege_withdrawn", "Permission withdrawn"],
  ["ca_compromise", "The authority's key was exposed"],
];

const label = (list: [string, string, ...string[]][], id: string | null | undefined) =>
  list.find((x) => x[0] === id)?.[1] ?? id ?? "";
/** "ml-dsa-65" -> "ML-DSA-65", "rsa-3072" -> "RSA 3072": an algorithm or a certificate's key, as people write it. */
export const algorithmName = (id: string) =>
  ALGORITHMS.find((x) => x[0] === id)?.[1] ??
  id
    .replace(/^rsa-(\d+)$/, "RSA $1")
    .replace(/^ecdsa-p(\d+)$/, "ECDSA P-$1")
    .replace(/^ed25519$/, "Ed25519");
export const profileName = (id: string) => label(PROFILES, id);
export const reasonName = (id: string | null | undefined) => label(REASONS, id);

/** Seconds since the epoch, from the API's RFC 3339 time. */
export const secs = (iso: string | null | undefined) => (iso ? Math.floor(Date.parse(iso) / 1000) : null);
/** Whole days from now to a time; negative once it has passed. */
export const daysLeft = (iso: string | null | undefined, now = NOW) => {
  const t = secs(iso);
  return t === null ? null : Math.floor((t - now) / DAY);
};

/** Within this many days of its end a certificate reads "Ends soon". */
const SOON_DAYS = 30;
export type CertStatus = "Valid" | "Ends soon" | "Expired" | "Revoked";
export function certStatus(c: Certificate, now = NOW): CertStatus {
  if (c.state === "revoked" || c.revoked_at) return "Revoked";
  const d = daysLeft(c.not_after, now)!;
  if (c.state === "expired" || d < 0) return "Expired";
  return d < SOON_DAYS ? "Ends soon" : "Valid";
}
export type AuthorityStatus = "Active" | "Waiting for certificate" | "Turned off" | "Revoked" | "Expired";
export function authorityStatus(a: Authority, now = NOW): AuthorityStatus {
  if (a.revoked_at) return "Revoked";
  if (a.status === "disabled") return "Turned off";
  if (a.status === "pending") return "Waiting for certificate";
  const d = daysLeft(a.not_after, now);
  return d !== null && d < 0 ? "Expired" : "Active";
}

/** The certificate's main name: its common name, else its first DNS name, else its first name of any kind. */
export const mainName = (c: Certificate) =>
  c.common_name || c.names.dns?.[0] || c.names.ip?.[0] || c.names.email?.[0] || c.names.uri?.[0] || c.serial;
/** Every name in the certificate, DNS names first. */
export const allNames = (c: Certificate) => [
  ...(c.names.dns ?? []),
  ...(c.names.ip ?? []),
  ...(c.names.email ?? []),
  ...(c.names.uri ?? []),
];

/** The authority and every authority above it, the authority first and the root (or the outside root's child) last. */
export function chainOf(all: Authority[], id: string | null | undefined): Authority[] {
  const out: Authority[] = [];
  let at = all.find((a) => a.id === id);
  while (at && !out.includes(at)) {
    out.push(at);
    at = all.find((a) => a.id === at!.parent_id);
  }
  return out;
}
/** The authorities as a tree: each root (or outside-root authority), then everything it signed, depth first. */
export function tree(all: Authority[]): { a: Authority; depth: number }[] {
  const out: { a: Authority; depth: number }[] = [];
  const walk = (a: Authority, depth: number) => {
    out.push({ a, depth });
    for (const c of all.filter((x) => x.parent_id === a.id).sort((x, y) => x.name.localeCompare(y.name)))
      walk(c, depth + 1);
  };
  for (const top of all.filter((a) => !a.parent_id || !all.some((p) => p.id === a.parent_id))) walk(top, 0);
  return out;
}
/** Whether this authority can issue certificates now: active, in date, and every authority above it the same. */
export const canIssue = (all: Authority[], id: string, now = NOW) =>
  chainOf(all, id).every((a) => authorityStatus(a, now) === "Active");
/** Whether this authority can sign a new intermediate: it can issue, and its path length leaves room for one. */
export const canSignIntermediate = (all: Authority[], id: string, now = NOW) => {
  const a = all.find((x) => x.id === id);
  return !!a && canIssue(all, id, now) && (a.path_len === null || a.path_len === undefined || a.path_len > 0);
};

export interface CertFilter {
  q?: string;
  status?: string[];
  authority?: string[];
  profile?: string[];
  key?: string[];
}
/** The certificates that match a search (name, serial or fingerprint) and the picked filters, soonest end first. */
export function filterCerts(certs: Certificate[], all: Authority[], f: CertFilter, now = NOW): Certificate[] {
  const q = f.q?.trim().toLowerCase();
  const nameOf = (id: string) => all.find((a) => a.id === id)?.name ?? id;
  return certs
    .filter(
      (c) =>
        (!q ||
          allNames(c).some((n) => n.toLowerCase().includes(q)) ||
          (c.common_name ?? "").toLowerCase().includes(q) ||
          c.serial.includes(q) ||
          c.fingerprint.startsWith(q.replace(/:/g, ""))) &&
        (!f.status?.length || f.status.includes(certStatus(c, now))) &&
        (!f.authority?.length || f.authority.includes(nameOf(c.ca_id))) &&
        (!f.profile?.length || f.profile.includes(profileName(c.profile))) &&
        (!f.key?.length || f.key.includes(algorithmName(c.key_type))),
    )
    .sort((a, b) => Date.parse(a.not_after) - Date.parse(b.not_after) || a.id.localeCompare(b.id));
}

/** One page of rows: `page` counts from 1 and is kept inside the pages there are. */
export function pageOf<T>(rows: T[], page: number, size: number) {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const at = Math.min(Math.max(1, page), pages);
  return {
    rows: rows.slice((at - 1) * size, at * size),
    page: at,
    pages,
    from: (at - 1) * size + 1,
  };
}

/** The counts and charts of the Overview page. */
export function summary(certs: Certificate[], all: Authority[], now = NOW) {
  const status = (s: CertStatus) => certs.filter((c) => certStatus(c, now) === s).length;
  const live = certs.filter((c) => ["Valid", "Ends soon"].includes(certStatus(c, now)));
  // What ends in each of the next 13 weeks, counted from today, each labelled by its first day in the viewer's zone.
  const weeks = Array.from({ length: 13 }, (_, i) => ({
    week: localDay(now + i * 7 * DAY),
    count: live.filter((c) => Math.floor(daysLeft(c.not_after, now)! / 7) === i).length,
  }));
  const keys = new Map<string, number>();
  for (const c of live) keys.set(algorithmName(c.key_type), (keys.get(algorithmName(c.key_type)) ?? 0) + 1);
  const issuedBy = all
    .filter((a) => a.kind !== "root" || certs.some((c) => c.ca_id === a.id))
    .map((a) => ({
      name: a.name,
      count: live.filter((c) => c.ca_id === a.id).length,
    }))
    .filter((x) => x.count > 0)
    .sort((a, b) => b.count - a.count);
  return {
    valid: status("Valid"),
    soon: status("Ends soon"),
    expired: status("Expired"),
    revoked: status("Revoked"),
    live: live.length,
    issued30: certs.filter((c) => Date.parse(c.created_at) / 1000 >= now - 30 * DAY).length,
    authorities: all.filter((a) => authorityStatus(a, now) === "Active").length,
    weeks,
    keys: [...keys].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
    issuedBy,
  };
}

/** A DNS name an authority may issue for: a label or a wildcard's `*.` and labels, dots between. */
export const dnsProblem = (v: string) =>
  /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(v)
    ? undefined
    : "Not a DNS name";
/** A pasted certificate request: one PEM block of that kind. */
export const csrProblem = (pem: string) =>
  !pem.trim()
    ? "Paste the certificate request"
    : /-----BEGIN (NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (NEW )?CERTIFICATE REQUEST-----/.test(pem)
      ? undefined
      : "This is not a certificate request. It starts with -----BEGIN CERTIFICATE REQUEST-----";

// The data the pages read, and how it is loaded.
export interface Pki {
  state: "loading" | "ready" | "error";
  error?: string;
  authorities: Authority[];
  certificates: Certificate[];
}

const iso = (s: number) => new Date(s * 1000).toISOString();
const hexOf = (seed: number, bytes: number) => {
  let x = seed * 2654435761;
  let out = "";
  for (let i = 0; i < bytes; i++) {
    x = (x * 1103515245 + 12345) >>> 0;
    out += ((x >>> 16) & 0xff).toString(16).padStart(2, "0");
  }
  return out;
};
const pemOf = (kind: string, seed: number, lines: number) => {
  let body = "";
  for (let i = 0; i < lines; i++) {
    const h = hexOf(seed + i, 48);
    body += btoa(h.slice(0, 48)).slice(0, 64) + "\n";
  }
  return `-----BEGIN ${kind}-----\n${body}-----END ${kind}-----\n`;
};

const sampleAuthority = (
  i: number,
  a: Pick<Authority, "id" | "name" | "kind" | "algorithm" | "status"> & Partial<Authority>,
  made: number,
  days: number,
): Authority => ({
  post_quantum: a.algorithm !== "ecdsa-p256",
  subject: `CN=${a.name}, O=Acme Inc, C=IL`,
  parent_id: null,
  path_len: a.kind === "root" ? null : 0,
  permitted_dns: [],
  excluded_dns: [],
  crl_url: `https://pki.acme.example/crl/${a.id}.crl`,
  not_before: a.status === "pending" ? null : iso(NOW - made * DAY),
  not_after: a.status === "pending" ? null : iso(NOW + (days - made) * DAY),
  fingerprint: a.status === "pending" ? null : hexOf(i * 7, 32),
  certificate_pem: a.status === "pending" ? null : pemOf("CERTIFICATE", i * 11, 9),
  request_pem: a.status === "pending" ? pemOf("CERTIFICATE REQUEST", i * 13, 7) : null,
  revoked_at: null,
  revocation_reason: null,
  created_at: iso(NOW - made * DAY),
  ...a,
});

export const SAMPLE_AUTHORITIES: Authority[] = [
  sampleAuthority(
    1,
    {
      id: "ca_root",
      name: "Acme Root",
      kind: "root",
      algorithm: "ml-dsa-87",
      status: "active",
    },
    420,
    3650,
  ),
  sampleAuthority(
    2,
    {
      id: "ca_prod",
      name: "Production TLS",
      kind: "intermediate",
      algorithm: "ml-dsa-65",
      status: "active",
      parent_id: "ca_root",
      // It signs Staging below it, so one more level may follow it.
      path_len: 1,
      permitted_dns: ["acme.example", "acme.internal"],
      excluded_dns: ["admin.acme.example"],
    },
    410,
    1825,
  ),
  sampleAuthority(
    3,
    {
      id: "ca_mesh",
      name: "Service mesh",
      kind: "intermediate",
      algorithm: "ml-dsa-65+ecdsa-p256",
      status: "active",
      parent_id: "ca_root",
      permitted_dns: ["mesh.acme.internal"],
    },
    200,
    1825,
  ),
  sampleAuthority(
    4,
    {
      id: "ca_staging",
      name: "Staging",
      kind: "intermediate",
      algorithm: "ml-dsa-44",
      status: "active",
      parent_id: "ca_prod",
      permitted_dns: ["staging.acme.internal"],
    },
    90,
    365,
  ),
  sampleAuthority(
    5,
    {
      id: "ca_devices",
      name: "Legacy devices",
      kind: "intermediate",
      algorithm: "ecdsa-p256",
      status: "disabled",
      parent_id: "ca_root",
      revoked_at: iso(NOW - 12 * DAY),
      revocation_reason: "superseded",
    },
    380,
    1825,
  ),
  sampleAuthority(
    6,
    {
      id: "ca_corp",
      name: "Acme Corporate",
      kind: "external",
      algorithm: "ml-dsa-65",
      status: "pending",
      path_len: 0,
    },
    1,
    0,
  ),
];

// Services, clients and the like, each with its authority, profile, key and where it is in its life.
const SAMPLE_CERTS: [
  cn: string,
  ca: string,
  profile: string,
  key: string,
  made: number,
  days: number,
  revoked?: string,
][] = [
  ["api.acme.example", "ca_prod", "server", "ml-dsa-65", 70, 90],
  ["checkout.acme.example", "ca_prod", "server", "ml-dsa-65", 85, 90],
  ["www.acme.example", "ca_prod", "server", "ml-dsa-65", 30, 90],
  ["auth.acme.example", "ca_prod", "server", "ml-dsa-65", 12, 90],
  ["status.acme.example", "ca_prod", "server", "ml-dsa-65", 88, 90],
  ["billing.acme.internal", "ca_prod", "server", "ml-dsa-65", 40, 90],
  ["search.acme.internal", "ca_prod", "server", "ml-dsa-65", 55, 90],
  ["ledger.acme.internal", "ca_prod", "server", "ml-dsa-87", 20, 180],
  ["reports.acme.internal", "ca_prod", "server", "ml-dsa-65", 95, 90],
  ["grafana.acme.internal", "ca_prod", "server", "ml-dsa-65", 62, 90],
  ["vpn.acme.example", "ca_prod", "server", "ml-dsa-65+ecdsa-p256", 140, 365],
  ["mail.acme.example", "ca_prod", "server", "ml-dsa-65+ecdsa-p256", 300, 365],
  ["old-api.acme.example", "ca_prod", "server", "ml-dsa-65", 60, 90, "superseded"],
  ["orders.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 5, 30],
  ["payments.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 26, 30],
  ["inventory.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 14, 30],
  ["users.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 3, 30],
  ["notify.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-44", 9, 30],
  ["gateway.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 28, 30],
  ["cache.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 18, 30],
  ["queue.mesh.acme.internal", "ca_mesh", "server_client", "ml-dsa-65", 22, 30],
  ["deploy-bot", "ca_mesh", "client", "ml-dsa-65", 10, 30],
  ["ci-runner-01", "ca_mesh", "client", "ml-dsa-65", 20, 30],
  ["ci-runner-02", "ca_mesh", "client", "ml-dsa-65", 33, 30],
  ["backup-agent", "ca_mesh", "client", "ml-dsa-65", 15, 30, "key_compromise"],
  ["api.staging.acme.internal", "ca_staging", "server", "ml-dsa-44", 6, 14],
  ["web.staging.acme.internal", "ca_staging", "server", "ml-dsa-44", 11, 14],
  ["db.staging.acme.internal", "ca_staging", "server", "ml-dsa-44", 2, 14],
  ["jobs.staging.acme.internal", "ca_staging", "server", "ml-dsa-44", 16, 14],
  ["badge-reader-lobby", "ca_devices", "client", "ecdsa-p256", 300, 365],
  ["badge-reader-floor2", "ca_devices", "client", "ecdsa-p256", 300, 365],
  ["printer-3f", "ca_devices", "client", "rsa-3072", 250, 365],
];

export const SAMPLE_CERTIFICATES: Certificate[] = SAMPLE_CERTS.map(([cn, ca, profile, key, made, days, revoked], i) => {
  const dns = profile === "client" ? [] : [cn];
  const end = NOW + (days - made) * DAY;
  const revokedAt = revoked ? NOW - Math.min(made, 3) * DAY : null;
  return {
    id: `crt_${hexOf(i + 100, 6)}`,
    ca_id: ca,
    serial: hexOf(i + 200, 16),
    profile,
    subject: `CN=${cn}`,
    common_name: cn,
    names: {
      dns,
      uri: profile === "client" ? [`spiffe://acme.internal/${cn}`] : [],
    },
    key_type: key,
    post_quantum: !["ecdsa-p256", "rsa-3072"].includes(key),
    not_before: iso(NOW - made * DAY),
    not_after: iso(end),
    fingerprint: hexOf(i + 300, 32),
    state: revoked ? "revoked" : end < NOW ? "expired" : "active",
    revoked_at: revokedAt ? iso(revokedAt) : null,
    revocation_reason: revoked ?? null,
    certificate_pem: pemOf("CERTIFICATE", i + 400, 10),
    chain_pem: pemOf("CERTIFICATE", i + 400, 10) + pemOf("CERTIFICATE", 22, 9) + pemOf("CERTIFICATE", 11, 9),
    created_at: iso(NOW - made * DAY),
  };
});

export const usePki = createStore<Pki>({
  state: "ready",
  authorities: SAMPLE_AUTHORITIES,
  certificates: SAMPLE_CERTIFICATES,
});

/** The store's rows outside React. */
const current = () => usePki.get();

let loading: Promise<void> | null = null;
/**
 * Reads the authorities and certificates from the API, once per page load (again after `reload`). On sample data
 * there is nothing to read: the store already holds the sample rows.
 */
export function load(force = false): Promise<void> {
  const send = live.send;
  if (!send) return Promise.resolve();
  if (loading && !force) return loading;
  if (!force) usePki.set({ state: "loading", authorities: [], certificates: [] });
  loading = Promise.all([
    send<{ items: Authority[] }>("GET", "/v1/pki/authorities"),
    send<{ items: Certificate[] }>("GET", "/v1/pki/certificates"),
  ]).then(
    ([a, c]) =>
      usePki.set({
        state: "ready",
        authorities: a.items,
        certificates: c.items,
      }),
    (e: Error) => usePki.set((s) => ({ ...s, state: "error", error: e.message })),
  );
  return loading;
}

const put = (c: Certificate) =>
  usePki.set((s) => ({
    ...s,
    certificates: [c, ...s.certificates.filter((x) => x.id !== c.id)],
  }));

/** Makes a root, or an intermediate under `parent_id`. On sample data the authority is made up on the spot. */
export async function createAuthority(body: NewAuthority): Promise<Authority> {
  if (live.send) {
    const a = await live.send<Authority>("POST", "/v1/pki/authorities", body);
    await load(true);
    return a;
  }
  const all = usePki.get().authorities;
  if (all.some((a) => a.name.toLowerCase() === body.name.trim().toLowerCase()))
    throw new Error(`An authority named ${body.name} already exists`);
  const n = all.length + 10;
  const root = !body.parent_id;
  const a = sampleAuthority(
    n,
    {
      id: `ca_${hexOf(n, 6)}`,
      name: body.name.trim(),
      kind: root ? "root" : "intermediate",
      algorithm: body.algorithm ?? "ml-dsa-65",
      status: "active",
      parent_id: body.parent_id ?? null,
      path_len: body.path_len ?? (root ? null : 0),
      permitted_dns: body.permitted_dns ?? [],
      excluded_dns: body.excluded_dns ?? [],
      crl_url: body.crl_url ?? null,
      subject: [
        `CN=${body.subject.common_name}`,
        body.subject.organization && `O=${body.subject.organization}`,
        body.subject.country && `C=${body.subject.country}`,
      ]
        .filter(Boolean)
        .join(", "),
    },
    0,
    body.validity_days ?? (root ? 3650 : 1825),
  );
  usePki.set((x) => ({ ...x, authorities: [...x.authorities, a] }));
  return a;
}

/** Signs a certificate request with an authority. On sample data the certificate is made up from the names given. */
export async function issue(caId: string, body: NewCertificate): Promise<Certificate> {
  if (live.send) {
    const c = await live.send<Certificate>(
      "POST",
      `/v1/pki/authorities/${encodeURIComponent(caId)}/certificates`,
      body,
    );
    put(c);
    return c;
  }
  const n = current().certificates.length + 500;
  const cn = body.names?.dns?.[0] ?? body.names?.uri?.[0] ?? "new-service.acme.internal";
  const ca = current().authorities.find((a) => a.id === caId)!;
  const days = body.validity_days ?? 90;
  const c: Certificate = {
    ...SAMPLE_CERTIFICATES[0]!,
    id: `crt_${hexOf(n, 6)}`,
    ca_id: caId,
    serial: hexOf(n, 16),
    profile: body.profile ?? "server",
    subject: `CN=${cn}`,
    common_name: cn,
    names: {
      dns: body.names?.dns ?? [cn],
      ip: body.names?.ip ?? [],
      uri: body.names?.uri ?? [],
    },
    key_type: ca.algorithm,
    post_quantum: ca.post_quantum,
    not_before: iso(NOW),
    not_after: iso(NOW + days * DAY),
    fingerprint: hexOf(n + 1, 32),
    state: "active",
    revoked_at: null,
    revocation_reason: null,
    created_at: iso(NOW),
  };
  put(c);
  return c;
}

/** Puts a certificate on its authority's revocation list. */
export async function revoke(id: string, reason: string): Promise<Certificate> {
  if (live.send) {
    const c = await live.send<Certificate>("POST", `/v1/pki/certificates/${encodeURIComponent(id)}/revoke`, { reason });
    put(c);
    return c;
  }
  const c = current().certificates.find((x) => x.id === id)!;
  const out = {
    ...c,
    state: "revoked" as const,
    revoked_at: iso(NOW),
    revocation_reason: reason,
  };
  put(out);
  return out;
}

/**
 * Turns an authority off: it signs nothing more. An intermediate also goes on its parent's revocation list, with the
 * reason given; a root takes no reason (nothing above it publishes a list).
 */
export async function disable(id: string, reason?: string): Promise<Authority> {
  if (live.send) {
    const q = reason ? `?reason=${encodeURIComponent(reason)}` : "";
    const a = await live.send<Authority>("POST", `/v1/pki/authorities/${encodeURIComponent(id)}/disable${q}`);
    await load(true);
    return a;
  }
  const a = current().authorities.find((x) => x.id === id)!;
  const out: Authority = {
    ...a,
    status: "disabled",
    ...(a.parent_id
      ? {
          revoked_at: iso(NOW),
          revocation_reason: reason ?? "cessation_of_operation",
        }
      : {}),
  };
  usePki.set((s) => ({
    ...s,
    authorities: s.authorities.map((x) => (x.id === id ? out : x)),
  }));
  return out;
}

/** Saves text as a file in the person's downloads. */
export function save(name: string, text: string, type = "application/x-pem-file") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement("a"), {
    href: url,
    download: name,
  });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
