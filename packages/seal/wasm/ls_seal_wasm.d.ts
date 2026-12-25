/* tslint:disable */
/* eslint-disable */

/**
 * The sealed write: `ciphertext` and `wrapped_dek`, both safe to send.
 */
export class Sealed {
  private constructor();
  free(): void;
  [Symbol.dispose](): void;
  readonly ciphertext: Uint8Array;
  readonly wrappedDek: Uint8Array;
}

/**
 * An SSH key: the file to seal and the line for the server's `authorized_keys`.
 */
export class SshKey {
  private constructor();
  free(): void;
  [Symbol.dispose](): void;
  /**
   * The private key in OpenSSH's format. Only to be sealed.
   */
  readonly file: string;
  /**
   * `ssh-ed25519 AAAA…`, with no comment. Not secret.
   */
  readonly public: string;
}

/**
 * Seal `value` for one secret version. Ids are the 16 raw bytes of each UUID. Refuses (and seals nothing) when
 * the seal key is not an X-Wing key or its signature does not verify under `verifying_key`.
 */
export function seal(
  value: string,
  verifying_key: Uint8Array | number[],
  org_id: Uint8Array | number[],
  environment_id: Uint8Array | number[],
  secret_id: Uint8Array | number[],
  version: number,
  key_id: Uint8Array | number[],
  public_key: Uint8Array | number[],
  signature: Uint8Array | number[],
): Sealed;

/**
 * Open a share with its link key. The value's bytes are returned to show to the person who opened the link.
 */
export function share_open(
  link: Uint8Array | number[],
  org_id: Uint8Array | number[],
  bind_id: Uint8Array | number[],
  version: number,
  ciphertext: Uint8Array | number[],
  wrapped_dek: Uint8Array | number[],
): Uint8Array;

/**
 * The public half of a link key: what the API stores so the gateway can seal a saved secret's data key to it.
 */
export function share_public_key(link: Uint8Array | number[]): Uint8Array;

/**
 * Seal a pasted `value` for a share link: version 1, bound to `(org, share id)`, its data key sealed to the link
 * key's public half.
 */
export function share_seal(
  value: string,
  link: Uint8Array | number[],
  org_id: Uint8Array | number[],
  share_id: Uint8Array | number[],
): Sealed;

/**
 * A new Ed25519 key from 36 random bytes: the seed, and the number OpenSSH's format repeats to check itself.
 */
export function ssh_key_new(random: Uint8Array | number[]): SshKey;

/**
 * Reads an Ed25519 key `ssh-keygen` wrote without a passphrase. The error says which of those it is not.
 */
export function ssh_key_read(file: string): SshKey;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
  readonly memory: WebAssembly.Memory;
  readonly __wbg_sealed_free: (a: number, b: number) => void;
  readonly __wbg_sshkey_free: (a: number, b: number) => void;
  readonly seal: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
    k: number,
    l: number,
    m: number,
    n: number,
    o: number,
    p: number,
    q: number,
  ) => [number, number, number];
  readonly sealed_ciphertext: (a: number) => [number, number];
  readonly sealed_wrappedDek: (a: number) => [number, number];
  readonly share_open: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
    k: number,
  ) => [number, number, number, number];
  readonly share_public_key: (a: number, b: number) => [number, number, number, number];
  readonly share_seal: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
  ) => [number, number, number];
  readonly ssh_key_new: (a: number, b: number) => [number, number, number];
  readonly ssh_key_read: (a: number, b: number) => [number, number, number];
  readonly sshkey_file: (a: number) => [number, number];
  readonly sshkey_public: (a: number) => [number, number];
  readonly __wbindgen_exn_store: (a: number) => void;
  readonly __externref_table_alloc: () => number;
  readonly __wbindgen_externrefs: WebAssembly.Table;
  readonly __wbindgen_malloc: (a: number, b: number) => number;
  readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
  readonly __wbindgen_free: (a: number, b: number, c: number) => void;
  readonly __externref_table_dealloc: (a: number) => void;
  readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init(
  module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>,
): Promise<InitOutput>;
