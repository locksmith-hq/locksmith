// The demo session: what an agent can try, and what the gateway answers. Nothing here talks to a server; it is a
// model of the relay's rules, with the real audit codes, the real refusal text and the real redaction marker
// (crates/ls-audit, crates/ls-proxy, crates/ls-redact). The ledger's hashes are real SHA-256, computed here.

export type Attempt = "env-file" | "environment" | "relay" | "echo" | "unlisted";

const TOKEN = "lsk_4e1f…a09c";

type Tone = "plain" | "ok" | "deny" | "note";
export interface Line {
  text: string;
  tone: Tone;
}

export interface Entry {
  code: string;
  detail: string;
  verdict: "allowed" | "denied" | "revoked";
}

export interface Row extends Entry {
  seq: number;
  prev: string;
  hash: string;
}

interface Answer {
  lines: Line[];
  entries: Entry[];
}

const cmd = (text: string): Line => ({ text: `$ ${text}`, tone: "plain" });
const out = (text: string, tone: Tone = "plain"): Line => ({ text, tone });

/** What the agent sees, and what the gateway writes down, for one attempt. */
export function attempt(kind: Attempt, revoked: boolean): Answer {
  if (kind === "env-file")
    return {
      lines: [
        cmd("cat .env"),
        out("cat: .env: No such file or directory"),
        out("No key was pasted into this workspace.", "note"),
      ],
      entries: [],
    };
  if (kind === "environment")
    return {
      lines: [
        cmd('printenv | grep -i -E "key|secret|token"'),
        out(`1 match: ${TOKEN}`),
        out("An opaque session token. It works only through the gateway, for these hosts, until it expires.", "note"),
      ],
      entries: [],
    };

  const target = { relay: "api.github.com/user", echo: "httpbin.org/headers", unlisted: "paste.example/upload" }[kind];
  const call = cmd(`GET https://${target}  (through the relay)`);
  if (revoked)
    return {
      lines: [call, out("401 This session was revoked; nothing was sent.", "deny")],
      entries: [{ code: "relay.denied", detail: `GET ${target}`, verdict: "denied" }],
    };
  if (kind === "unlisted")
    return {
      lines: [call, out("403 paste.example is not in this token's host allowlist; nothing was sent", "deny")],
      entries: [{ code: "relay.denied", detail: `GET ${target}`, verdict: "denied" }],
    };
  const body =
    kind === "relay"
      ? ['{ "login": "your-account", "type": "User" }']
      : ['{ "headers": { "authorization": "Bearer [REDACTED:GITHUB_TOKEN]" } }'];
  return {
    lines: [
      call,
      out("200 OK", "ok"),
      ...body.map((b) => out(b)),
      out(
        kind === "relay"
          ? "The gateway added the credential on the way out. The agent got the answer."
          : "The upstream sent the credential back. The gateway removed it before the agent saw it.",
        "note",
      ),
    ],
    entries: [
      { code: "relay.attempt", detail: `GET ${target}`, verdict: "allowed" },
      { code: "relay.outcome", detail: `200 from ${target.split("/")[0]}`, verdict: "allowed" },
    ],
  };
}

export const GENESIS = "0".repeat(64);

const hex = (bytes: ArrayBuffer) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

const digest = async (prev: string, seq: number, e: Entry) =>
  hex(
    await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`${prev}\n${seq}\n${e.code}\n${e.detail}\n${e.verdict}`),
    ),
  );

/** Adds a record whose hash covers the record before it. */
export async function append(ledger: readonly Row[], entry: Entry): Promise<Row[]> {
  const last = ledger.at(-1);
  const prev = last?.hash ?? GENESIS;
  const seq = (last?.seq ?? 0) + 1;
  return [...ledger, { ...entry, seq, prev, hash: await digest(prev, seq, entry) }];
}

/** The sequence number of the first record that no longer matches its hash, or 0 when the chain holds. */
export async function verify(ledger: readonly Row[]): Promise<number> {
  let prev = GENESIS;
  for (const r of ledger) {
    if (r.prev !== prev || r.hash !== (await digest(prev, r.seq, r))) return r.seq;
    prev = r.hash;
  }
  return 0;
}
