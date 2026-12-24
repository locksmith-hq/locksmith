// AWS and Google Cloud as a gateway meets them, on this machine: their real host names answer here (/etc/hosts and port
// 443, so this needs root, as in a cloud sandbox), with certificates of a CA only the gateway under test trusts. Each
// fake checks what the real one would: AWS the signature of every call, Google the identity token against the keys the
// gateway publishes. Nothing here prints a credential.
import { execFileSync } from "node:child_process";
import { createHash, createHmac, createPublicKey, generateKeyPairSync, randomBytes, verify } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import type { IncomingMessage } from "node:http";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { newStoreKey, startGateway, type Gateway } from "./gateways";

const REGION = "us-east-1";
const HOSTS = [
  `sts.${REGION}.amazonaws.com`,
  `dynamodb.${REGION}.amazonaws.com`,
  `s3.${REGION}.amazonaws.com`,
  "iam.amazonaws.com",
  "sts.googleapis.com",
  "iamcredentials.googleapis.com",
  "storage.googleapis.com",
  "bigquery.googleapis.com",
];
/** Google's sign-in is only called at a public address, so it answers at one (of Google's own for private networks) that
 * this machine takes for itself. */
const AT = "199.36.153.8";
/** The gateway's own AWS account. */
const OWN_ACCOUNT = "999988887777";
/** The gateway's public address: Google reads the issuer's files there. Here the fake reads them from the gateway. */
const PUBLIC = "https://gateway.e2e.test";

type CloudCall = { host: string; method: string; path: string; body: string; principal: string };
export type Clouds = {
  gateway: Gateway;
  /** Calls the clouds accepted, sign-in left out. */
  calls: CloudCall[];
  /** Roles assumed: the external id each came with, and the session policy. */
  assumed: { role: string; externalId: string; session: string; policy: string }[];
  /** Subjects Google let in. */
  subjects: string[];
  /** What the next AWS sign-ins or Google sign-ins answer in place of letting the gateway in. */
  refuse: { aws?: number; google?: number };
  /** Whether `text` holds a credential the clouds gave the gateway. */
  leaked: (text: string) => boolean;
  /** AWS external ids and Google subjects that are trusted; empty: any. */
  trust: { externalIds: Set<string>; subjects: Set<string> };
  close: () => Promise<void>;
};

/** Whether this machine can stand in for the clouds: a throwaway one, since the names are taken for all of it. */
export const canFakeClouds =
  process.platform === "linux" &&
  process.getuid?.() === 0 &&
  Boolean(process.env.CLAUDE_CODE_REMOTE || process.env.CI || process.env.E2E_FAKE_CLOUDS);

const sha = (d: string | Buffer) => createHash("sha256").update(d).digest("hex");
const mac = (key: string | Buffer, d: string) => createHmac("sha256", key).update(d).digest();

function certificates() {
  const dir = mkdtempSync(join(tmpdir(), "clouds-"));
  const ssl = (...a: string[]) => execFileSync("openssl", a, { cwd: dir, stdio: "pipe" });
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  ssl("req", "-x509", ...ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Locksmith fake clouds");
  ssl("req", ...ec, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=clouds");
  writeFileSync(
    join(dir, "ext"),
    `subjectAltName=${HOSTS.map((h) => `DNS:${h}`).join(",")}\nextendedKeyUsage=serverAuth\n`,
  );
  ssl(
    "x509",
    "-req",
    "-in",
    "leaf.csr",
    "-CA",
    "ca.pem",
    "-CAkey",
    "ca.key",
    "-CAcreateserial",
    "-days",
    "2",
    "-out",
    "leaf.pem",
    "-extfile",
    "ext",
  );
  const read = (f: string) => readFileSync(join(dir, f), "utf8");
  writeFileSync(join(dir, "bundle.pem"), read("ca.pem") + readFileSync("/etc/ssl/certs/ca-certificates.crt", "utf8"));
  return { bundle: join(dir, "bundle.pem"), key: read("leaf.key"), cert: read("leaf.pem") };
}

/** Whether the signature of an AWS call is right for `secret` (Signature Version 4). */
function signed(req: IncomingMessage, body: Buffer, secret: string) {
  const auth = req.headers.authorization ?? "";
  const part = (n: string) => new RegExp(`${n}=([^,\\s]+)`).exec(auth)?.[1] ?? "";
  const names = part("SignedHeaders").split(";");
  const scope = part("Credential").split("/").slice(1);
  const url = new URL(req.url ?? "/", `https://${req.headers.host}`);
  const enc = (s: string) =>
    encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  const query = [...url.searchParams]
    .map(([k, v]) => `${enc(k)}=${enc(v)}`)
    .sort()
    .join("&");
  const canonical = [
    req.method,
    url.pathname,
    query,
    ...names.map(
      (n) =>
        `${n}:${String(req.headers[n] ?? "")
          .trim()
          .replace(/\s+/g, " ")}`,
    ),
    "",
    names.join(";"),
    String(req.headers["x-amz-content-sha256"] ?? sha(body)),
  ].join("\n");
  const text = ["AWS4-HMAC-SHA256", req.headers["x-amz-date"], scope.join("/"), sha(canonical)].join("\n");
  const key = scope.reduce<string | Buffer>((k, s) => mac(k, s), `AWS4${secret}`);
  return names.includes("host") && mac(key, text).toString("hex") === part("Signature");
}

/** Gives the loopback the address the names point to, or takes it away. Not every sandbox has `ip`, so with ioctl. */
function address(on: boolean) {
  const call = on
    ? "0x8916, struct.pack('16sH2s4s8s', b'lo:9', 2, b'', socket.inet_aton(sys.argv[1]), b'')" // SIOCSIFADDR
    : "0x8914, struct.pack('16sh22x', b'lo:9', 0)"; // SIOCSIFFLAGS: an alias that goes down is gone
  execFileSync("python3", ["-c", `import fcntl,socket,struct,sys; fcntl.ioctl(socket.socket(), ${call})`, AT]);
}

/** Points the names at this machine. */
function takeNames() {
  address(true);
  const missing = HOSTS.filter((h) => !readFileSync("/etc/hosts", "utf8").includes(`${AT} ${h}\n`));
  if (missing.length) appendFileSync("/etc/hosts", missing.map((h) => `${AT} ${h}\n`).join(""));
}

/** Gives the names back, so that nothing else on this machine meets the fakes. */
function releaseNames() {
  const hosts = readFileSync("/etc/hosts", "utf8");
  // Written in place: in a container the file is a mount, which can't be replaced.
  writeFileSync(
    "/etc/hosts",
    hosts
      .split("\n")
      .filter((l) => !l.startsWith(`${AT} `))
      .join("\n"),
  );
  address(false);
}

export async function startClouds(env: Record<string, string> = {}): Promise<Clouds> {
  const tls = certificates();
  const own = { id: "AKIDGATEWAYE2E", secret: randomBytes(20).toString("hex") };
  const keys = new Map([[own.id, { secret: own.secret, token: "", principal: "gateway" }]]);
  const tokens = new Map<string, string>();
  const c: Omit<Clouds, "gateway" | "close" | "leaked"> = {
    calls: [],
    assumed: [],
    subjects: [],
    refuse: {},
    trust: { externalIds: new Set(), subjects: new Set() },
  };
  let gateway: Gateway | undefined;

  const aws = (req: IncomingMessage, host: string, body: Buffer): [number, string] => {
    const id = /Credential=([^/]+)/.exec(req.headers.authorization ?? "")?.[1] ?? "";
    const k = keys.get(id);
    if (!k || (k.token && req.headers["x-amz-security-token"] !== k.token) || !signed(req, body, k.secret))
      return [403, "<Error><Code>SignatureDoesNotMatch</Code></Error>"];
    if (!host.startsWith("sts.")) {
      c.calls.push({
        host,
        method: req.method ?? "",
        path: req.url ?? "",
        body: body.toString(),
        principal: k.principal,
      });
      return [
        200,
        JSON.stringify({ ok: true, by: k.principal, echo: String(req.headers["x-echo-credential"] ? k.token : "") }),
      ];
    }
    const q = new URLSearchParams(body.toString());
    if (q.get("Action") !== "AssumeRole") {
      c.calls.push({
        host,
        method: req.method ?? "",
        path: req.url ?? "",
        body: body.toString(),
        principal: k.principal,
      });
      return [
        200,
        `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::${OWN_ACCOUNT}:user/${k.principal}</Arn><UserId>AIDA</UserId><Account>${OWN_ACCOUNT}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
      ];
    }
    const externalId = q.get("ExternalId") ?? "";
    if (c.refuse.aws)
      return [
        c.refuse.aws,
        "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>",
      ];
    if (c.trust.externalIds.size && !c.trust.externalIds.has(externalId))
      return [
        403,
        "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>",
      ];
    const role = q.get("RoleArn") ?? "";
    const session = q.get("RoleSessionName") ?? "";
    c.assumed.push({ role, externalId, session, policy: q.get("Policy") ?? "" });
    const got = {
      id: `ASIA${randomBytes(8).toString("hex").toUpperCase()}`,
      secret: randomBytes(20).toString("hex"),
      token: randomBytes(48).toString("base64"),
    };
    keys.set(got.id, { ...got, principal: session });
    const ends = new Date(Date.now() + Number(q.get("DurationSeconds") ?? 900) * 1000).toISOString();
    return [
      200,
      `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>${got.id}</AccessKeyId><SecretAccessKey>${got.secret}</SecretAccessKey><SessionToken>${got.token}</SessionToken><Expiration>${ends}</Expiration></Credentials><AssumedRoleUser><Arn>${role}/${session}</Arn><AssumedRoleId>AROAX:${session}</AssumedRoleId></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>`,
    ];
  };

  const google = async (req: IncomingMessage, host: string, body: Buffer): Promise<[number, string]> => {
    const give = (principal: string) => {
      const t = `ya29.${randomBytes(40).toString("base64url")}`;
      tokens.set(t, principal);
      return t;
    };
    if (host.startsWith("sts.")) {
      if (c.refuse.google) return [c.refuse.google, JSON.stringify({ error: "invalid_grant" })];
      const q = new URLSearchParams(body.toString());
      const [h, p, s] = (q.get("subject_token") ?? "").split(".") as [string, string, string];
      const read = (t: string) => JSON.parse(Buffer.from(t, "base64url").toString());
      const claims = read(p) as { iss: string; sub: string; aud: string; exp: number };
      if (!claims.iss.startsWith(PUBLIC)) return [400, JSON.stringify({ error: "invalid_grant" })];
      const at = claims.iss.replace(PUBLIC, gateway!.url);
      const meta = (await (await fetch(`${at}/.well-known/openid-configuration`)).json()) as {
        issuer: string;
        jwks_uri: string;
      };
      const jwks = (await (await fetch(meta.jwks_uri.replace(PUBLIC, gateway!.url))).json()) as {
        keys: { kid: string }[];
      };
      const jwk = jwks.keys.find((k) => k.kid === read(h).kid);
      const good =
        jwk &&
        meta.issuer === claims.iss &&
        claims.exp * 1000 > Date.now() &&
        claims.aud === `https:${q.get("audience")}` &&
        verify(
          "sha256",
          Buffer.from(`${h}.${p}`),
          { key: createPublicKey({ key: jwk as never, format: "jwk" }), dsaEncoding: "ieee-p1363" },
          Buffer.from(s, "base64url"),
        );
      if (!good || (c.trust.subjects.size && !c.trust.subjects.has(claims.sub)))
        return [400, JSON.stringify({ error: "invalid_grant" })];
      c.subjects.push(claims.sub);
      return [
        200,
        JSON.stringify({
          access_token: give(claims.sub),
          expires_in: 3600,
          token_type: "Bearer",
          issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        }),
      ];
    }
    const token = (req.headers.authorization ?? "").replace("Bearer ", "");
    const by = tokens.get(token);
    if (!by) return [401, JSON.stringify({ error: { code: 401 } })];
    if (host.startsWith("iamcredentials.")) {
      const account = /serviceAccounts\/([^:]+):/.exec(decodeURIComponent(req.url ?? ""))?.[1] ?? "";
      return [
        200,
        JSON.stringify({ accessToken: give(account), expireTime: new Date(Date.now() + 3600_000).toISOString() }),
      ];
    }
    c.calls.push({ host, method: req.method ?? "", path: req.url ?? "", body: body.toString(), principal: by });
    return [200, JSON.stringify({ ok: true, by, echo: req.headers["x-echo-credential"] ? token : "" })];
  };

  const server = createServer({ key: tls.key, cert: tls.cert }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (d: Buffer) => chunks.push(d));
    req.on("end", async () => {
      const host = (req.headers.host ?? "").split(":")[0]!;
      const body = Buffer.concat(chunks);
      const [status, out] = host.endsWith("googleapis.com")
        ? await google(req, host, body).catch((e: Error): [number, string] => [500, e.message])
        : aws(req, host, body);
      res.writeHead(status, { "content-type": out.startsWith("<") ? "text/xml" : "application/json" }).end(out);
    });
  });
  const stop = async () => {
    try {
      await gateway?.stop();
    } finally {
      releaseNames();
      server.closeAllConnections();
      await new Promise((ok) => server.close(ok));
    }
  };
  try {
    takeNames();
    await new Promise<void>((ok, no) => server.once("error", no).listen(443, AT, ok));
    gateway = await startGateway({
      storeKey: newStoreKey(),
      env: {
        SSL_CERT_FILE: tls.bundle,
        LOCKSMITH_GATEWAY_PUBLIC_URL: PUBLIC,
        LOCKSMITH_GATEWAY_ISSUER_KEY: issuerKey(),
        AWS_ACCESS_KEY_ID: own.id,
        AWS_SECRET_ACCESS_KEY: own.secret,
        ...env,
      },
    });
  } catch (e) {
    await stop();
    throw e;
  }
  return {
    ...c,
    gateway,
    leaked: (text) =>
      [...tokens.keys(), ...[...keys.values()].flatMap((k) => [k.secret, k.token].filter(Boolean))].some((s) =>
        text.includes(s),
      ),
    close: stop,
  };
}

/** A key the gateway signs its identity tokens with. */
const issuerKey = () =>
  generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
