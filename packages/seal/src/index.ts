// Seals a secret value in the browser (t7 design decision 4), so the API only ever receives ciphertext.
// The crypto is ls-envelope compiled to WebAssembly (`crates/ls-seal-wasm`, rebuilt by `scripts/seal-wasm.sh`);
// this file only converts base64 and checks the key belongs to the environment being written. The ids a value is
// bound to are internal ids the API hands over only as opaque `*_ref` values (16 bytes, base64url).
// Nothing here logs, stores or returns the value.
import init, {
  seal as sealWasm,
  share_open as shareOpenWasm,
  share_public_key as sharePublicKeyWasm,
  share_seal as shareSealWasm,
  ssh_key_new as sshKeyNewWasm,
  ssh_key_read as sshKeyReadWasm,
} from "../wasm/ls_seal_wasm.js";

/** An environment seal key as the API returns it (`GET .../seal-key`). Public data only. */
export interface SealKey {
  key_ref: string;
  org_ref: string;
  /** The environment's public id. */
  environment_id: string;
  environment_ref: string;
  /** X-Wing (ML-KEM-768 + X25519) public key, 1216 bytes, base64. */
  public_key: string;
  /** Hybrid Ed25519 + ML-DSA-65 signature over (org, environment, key id, public key), 3373 bytes, base64. */
  signature: string;
}

/** What `POST .../sealed-versions` takes besides `version` and `key_id`. Safe to send. */
export interface SealedValue {
  ciphertext: string;
  wrapped_dek: string;
}

export interface SealInput {
  /** The value to seal. The caller clears its own copy (the input field) right after. */
  value: string;
  /** The pinned hybrid verifying key of the seal-key signer (Ed25519 then ML-DSA-65, 1984 bytes), base64. Several,
   * separated by commas, while the signer is being replaced: any one of them may have signed. Never taken from the
   * API. */
  verifyingKey: string;
  key: SealKey;
  /** The environment the caller is writing to (its public id): the key must be this environment's. */
  environmentId: string;
  /** The secret's `seal_ref`. */
  secretRef: string;
  /** The version being written: the secret's `version_count` + 1. */
  version: number;
}

let ready: Promise<unknown> | undefined;

/**
 * Load the WebAssembly module once. In a browser the default fetches the `.wasm` next to the glue (Vite serves and
 * fingerprints it); tests in Node pass the bytes.
 */
export function initSeal(source?: BufferSource | URL | string): Promise<unknown> {
  ready ??= init(source === undefined ? undefined : { module_or_path: source });
  return ready;
}

/** The 16 bytes of a `*_ref` value. */
function refBytes(ref: string): Uint8Array {
  const b = fromB64Url(ref);
  if (b.length !== 16) throw new Error("not a sealing ref");
  return b;
}

function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]!);
  return btoa(s);
}

/**
 * Seal `value` for one version. Throws, and seals nothing, when the key is not the target environment's or its
 * signature does not verify under the pinned verifying key (a server that serves its own key gets nothing).
 */
export async function sealValue(input: SealInput): Promise<SealedValue> {
  await initSeal();
  if (input.key.environment_id !== input.environmentId) throw new Error("the seal key belongs to another environment");
  if (!Number.isInteger(input.version) || input.version < 1) throw new Error("the version must be 1 or more");
  const sealTo = (pinned: string) =>
    sealWasm(
      input.value,
      fromB64(pinned),
      refBytes(input.key.org_ref),
      refBytes(input.key.environment_ref),
      refBytes(input.secretRef),
      input.version,
      refBytes(input.key.key_ref),
      fromB64(input.key.public_key),
      fromB64(input.key.signature),
    );
  let sealed: ReturnType<typeof sealWasm> | undefined;
  let refused: unknown;
  for (const pinned of input.verifyingKey.split(",")) {
    try {
      sealed = sealTo(pinned);
      break;
    } catch (e) {
      refused = e;
    }
  }
  if (!sealed) throw refused;
  try {
    return { ciphertext: toB64(sealed.ciphertext), wrapped_dek: toB64(sealed.wrappedDek) };
  } finally {
    sealed.free();
  }
}

/**
 * The hex SHA-256 of a seal key's public half, for a job outside the browser that seals to this key and to no other.
 * Throws like `sealValue` when the pinned signer did not sign the key: the check is that one, with a throwaway value.
 */
export async function sealKeyDigest(verifyingKey: string, key: SealKey): Promise<string> {
  await sealValue({
    value: "-",
    verifyingKey,
    key,
    environmentId: key.environment_id,
    secretRef: key.org_ref,
    version: 1,
  });
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", fromB64(key.public_key).slice().buffer));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- Share links ----
// A share link carries a 32-byte link key after `#` (base64url), so no server ever sees it. The API is given the
// key's public half, the lookup (a hash of the key, to find the share with) and, for a pasted value, the sealed value.

function toB64Url(b: Uint8Array): string {
  return toB64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64Url(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error("not base64url");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return fromB64(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
}

const LOOKUP_DOMAIN = new TextEncoder().encode("locksmith-share-lookup-v1");

/** A new link key. Its text goes after `#` in the link and nowhere else. */
export interface ShareLink {
  /** The link key, base64url (43 characters). Never sent to a server. */
  key: string;
  /** Its X-Wing (hybrid post-quantum) public half, base64: the API stores it. */
  publicKey: string;
  /** SHA-256 of a domain label and the key, base64url: the API finds the share by it. Does not reveal the key. */
  lookup: string;
}

/** The lookup for a link key: what the open page sends to find the share. */
export async function shareLookup(key: string): Promise<string> {
  const k = fromB64Url(key);
  if (k.length !== 32) throw new Error("the link key must be 32 bytes");
  const data = new Uint8Array(LOOKUP_DOMAIN.length + 32);
  data.set(LOOKUP_DOMAIN);
  data.set(k, LOOKUP_DOMAIN.length);
  return toB64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
}

/** Make a fresh link key from the platform's CSPRNG. */
export async function newShareLink(): Promise<ShareLink> {
  await initSeal();
  const k = crypto.getRandomValues(new Uint8Array(32));
  const key = toB64Url(k);
  return { key, publicKey: toB64(sharePublicKeyWasm(k)), lookup: await shareLookup(key) };
}

/** 16 fresh random bytes as a `*_ref` value: what a pasted share value is bound to. */
export function newBindRef(): string {
  return toB64Url(crypto.getRandomValues(new Uint8Array(16)));
}

/** Seal a pasted value for a share link (version 1, bound to the org's `seal_ref` and a bind ref the console chose). */
export async function sealShare(input: {
  value: string;
  link: ShareLink;
  orgRef: string;
  bindRef: string;
}): Promise<SealedValue> {
  await initSeal();
  const sealed = shareSealWasm(
    input.value,
    fromB64Url(input.link.key),
    refBytes(input.orgRef),
    refBytes(input.bindRef),
  );
  try {
    return { ciphertext: toB64(sealed.ciphertext), wrapped_dek: toB64(sealed.wrappedDek) };
  } finally {
    sealed.free();
  }
}

/** What the API answers for an open share: where its envelope is bound and the two blobs. */
export interface OpenedShareMaterial {
  org_ref: string;
  bind_ref: string;
  version: number;
  ciphertext: string;
  wrapped_dek: string;
}

/** Open a share with the link key. Returns the value as text; throws when the key does not open it. */
export async function openShare(key: string, m: OpenedShareMaterial): Promise<string> {
  await initSeal();
  const bytes = shareOpenWasm(
    fromB64Url(key),
    refBytes(m.org_ref),
    refBytes(m.bind_ref),
    m.version,
    fromB64(m.ciphertext),
    fromB64(m.wrapped_dek),
  );
  return new TextDecoder().decode(bytes);
}

// ---- SSH keys ----

/** The key agents log in to a server with. */
export interface SshKey {
  /** The private key file. Only ever passed to `sealValue`. */
  file: string;
  /** `ssh-ed25519 AAAA…`: what the server's `authorized_keys` gets. Not secret. */
  publicKey: string;
}

function takeSshKey(made: ReturnType<typeof sshKeyReadWasm>): SshKey {
  try {
    return { file: made.file, publicKey: made.public };
  } finally {
    made.free();
  }
}

/** Makes a new Ed25519 key in this browser. */
export async function newSshKey(): Promise<SshKey> {
  await initSeal();
  return takeSshKey(sshKeyNewWasm(crypto.getRandomValues(new Uint8Array(36))));
}

/** Reads a pasted private key. Throws "the private key has a passphrase" and the like, never with the key in it. */
export async function readSshKey(file: string): Promise<SshKey> {
  await initSeal();
  return takeSshKey(sshKeyReadWasm(file));
}
