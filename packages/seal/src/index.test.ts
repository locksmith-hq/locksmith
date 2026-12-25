import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import {
  initSeal,
  newBindRef,
  newShareLink,
  newSshKey,
  openShare,
  readSshKey,
  sealKeyDigest,
  sealShare,
  sealValue,
  shareLookup,
  type SealKey,
} from "./index";

// The hybrid signer, X-Wing key and ids of vector "sequential" in crates/ls-envelope/vectors/seal-key-sig-v2.json
// (written by pyca/cryptography: Ed25519 and ML-DSA-65 over an X-Wing key).
const vectors = JSON.parse(
  readFileSync(new URL("../../../crates/ls-envelope/vectors/seal-key-sig-v2.json", import.meta.url), "utf8"),
) as { vectors: Record<string, string>[] };
const v = vectors.vectors[0]!;
const hex = (h: string) => Buffer.from(h, "hex");
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
// A `*_ref` value: the 16 bytes of an internal id, base64url.
const ref = (h: string) => Buffer.from(h.replace(/-/g, ""), "hex").toString("base64url");
const SECRET = "0192f0a0-0000-7000-8000-0000000000c1";

const key: SealKey = {
  key_ref: ref(v.key_id!),
  org_ref: ref(v.org_id!),
  environment_id: "env_0000000000test",
  environment_ref: ref(v.environment_id!),
  public_key: b64(hex(v.public_key!)),
  signature: b64(hex(v.signature!)),
};
const input = {
  value: "canary-seal-7c1e",
  verifyingKey: b64(hex(v.vk_g!)),
  key,
  environmentId: key.environment_id,
  secretRef: ref(SECRET),
  version: 1,
};

beforeAll(async () => {
  await initSeal(readFileSync(new URL("../wasm/ls_seal_wasm_bg.wasm", import.meta.url)));
});

describe("sealValue", () => {
  it("returns an A0-7 payload and a 1188-byte X-Wing-sealed data key for a key the pinned signer signed", async () => {
    const out = await sealValue(input);
    const ct = Buffer.from(out.ciphertext, "base64");
    const wd = Buffer.from(out.wrapped_dek, "base64");
    expect([...ct.subarray(0, 4)]).toEqual([0x4c, 0x53, 1, 1]);
    expect(ct.length).toBe(48 + input.value.length);
    expect([...wd.subarray(0, 4)]).toEqual([0x4c, 0x53, 1, 4]);
    expect(wd.subarray(4, 20).toString("hex")).toBe(v.key_id);
    expect(wd.length).toBe(1188);
    expect(JSON.stringify(out)).not.toContain(input.value);
    expect(ct.includes(Buffer.from(input.value))).toBe(false);
    // Fresh data key and ephemeral key every time.
    expect((await sealValue(input)).wrapped_dek).not.toBe(out.wrapped_dek);
  });

  it("seals to a key that any of several pinned signers signed, while the signer is being replaced", async () => {
    const other = b64(hex(vectors.vectors[2]!.vk_g!));
    for (const verifyingKey of [`${input.verifyingKey},${other}`, `${other},${input.verifyingKey}`]) {
      expect((await sealValue({ ...input, verifyingKey })).wrapped_dek).toBeTruthy();
    }
    await expect(sealValue({ ...input, verifyingKey: `${other},${other}` })).rejects.toThrow(/not signed/);
  });

  it("seals nothing for a key the pinned signer did not sign, or another environment's key", async () => {
    // Another X-Wing key (vector "other-key") under this key's signature, and an older X25519-sized key.
    const forged = { ...key, public_key: b64(hex(vectors.vectors[2]!.public_key!)) };
    await expect(sealValue({ ...input, key: forged })).rejects.toThrow(/not signed/);
    await expect(sealValue({ ...input, key: { ...key, public_key: b64(Buffer.alloc(32, 7)) } })).rejects.toThrow();
    // Another signer, a classical-only (Ed25519) verifying key, and a signature missing its ML-DSA half.
    await expect(sealValue({ ...input, verifyingKey: b64(hex(vectors.vectors[2]!.vk_g!)) })).rejects.toThrow(
      /not signed/,
    );
    await expect(sealValue({ ...input, verifyingKey: b64(hex(v.vk_g!).subarray(0, 32)) })).rejects.toThrow();
    await expect(
      sealValue({ ...input, key: { ...key, signature: b64(hex(v.signature!).subarray(0, 64)) } }),
    ).rejects.toThrow();
    // A signed key, but the server says it is for another environment than the one being written.
    await expect(sealValue({ ...input, environmentId: "env_00000000other" })).rejects.toThrow(/another environment/);
    await expect(sealValue({ ...input, value: "" })).rejects.toThrow(/empty/);
    await expect(sealValue({ ...input, version: 0 })).rejects.toThrow();
  });

  it("names a signed key by the hash of its public half, and no other key", async () => {
    const want = createHash("sha256").update(hex(v.public_key!)).digest("hex");
    expect(await sealKeyDigest(input.verifyingKey, key)).toBe(want);
    const forged = { ...key, public_key: b64(hex(vectors.vectors[2]!.public_key!)) };
    await expect(sealKeyDigest(input.verifyingKey, forged)).rejects.toThrow(/not signed/);
  });

  // `GEN_SEAL_VECTOR=1 npx vitest run` writes crates/ls-envelope/vectors/browser-sealed-v2.json: a value sealed by
  // this WebAssembly build to the vector's X-Wing key, which ls-envelope's test opens natively (the cross-language
  // check).
  it.runIf(process.env["GEN_SEAL_VECTOR"])("writes the browser-sealed vector", async () => {
    const out = await sealValue({ ...input, version: 3 });
    const file = {
      comment: "Sealed by packages/seal (WebAssembly); opened natively by ls-envelope's sealed_write test.",
      sk_r: v.xwing_sk,
      org_id: v.org_id,
      secret_id: SECRET.replace(/-/g, ""),
      version: 3,
      value: input.value,
      ciphertext: Buffer.from(out.ciphertext, "base64").toString("hex"),
      wrapped_dek: Buffer.from(out.wrapped_dek, "base64").toString("hex"),
    };
    writeFileSync(
      new URL("../../../crates/ls-envelope/vectors/browser-sealed-v2.json", import.meta.url),
      JSON.stringify(file, null, 2) + "\n",
    );
  });
});

describe("share links", () => {
  const ORG = "0192f0a0-0000-7000-8000-0000000000a1";

  it("seals a pasted value that only the link key opens", async () => {
    const link = await newShareLink();
    expect(link.key).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(link.publicKey, "base64").length).toBe(1216);
    expect(link.lookup).not.toContain(link.key);
    expect(await shareLookup(link.key)).toBe(link.lookup);
    const bind = newBindRef();
    expect(bind).toMatch(/^[A-Za-z0-9_-]{22}$/);
    const sealed = await sealShare({ value: "canary-share-91", link, orgRef: ref(ORG), bindRef: bind });
    expect(JSON.stringify(sealed)).not.toContain("canary-share-91");
    const m = { org_ref: ref(ORG), bind_ref: bind, version: 1, ...sealed };
    expect(await openShare(link.key, m)).toBe("canary-share-91");
    const other = await newShareLink();
    await expect(openShare(other.key, m)).rejects.toThrow(/does not open/);
    await expect(openShare(link.key, { ...m, version: 2 })).rejects.toThrow(/does not open/);
  });
});

describe("SSH keys", () => {
  it("makes a new key each time, whose file reads back as the same key", async () => {
    const a = await newSshKey();
    const b = await newSshKey();
    expect(a.publicKey).toMatch(/^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$/);
    expect(b.publicKey).not.toBe(a.publicKey);
    expect(a.file.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----\n")).toBe(true);
    expect(await readSshKey(`\n${a.file}\n`)).toEqual(a);
  });

  it("refuses what is not a private key, without repeating it", async () => {
    await expect(readSshKey("canary-ssh-41f0")).rejects.toThrow(/^not an OpenSSH private key$/);
  });
});
