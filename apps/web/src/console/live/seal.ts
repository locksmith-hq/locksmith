// Sealing a value in the browser before it is sent.
import { setting } from "../runtimeSettings";
import type { SealKey } from "@locksmith/control-plane-client";
import { api, id } from "./ids";
import { detectService } from "@locksmith/service-catalog";

/**
 * The seal-key signer's public key, built into the console (`VITE_SEAL_VERIFYING_KEY`), or for a self-hosted build
 * the one in the server's `/config.json` (./runtimeSettings.ts), as trusted as the script itself. It is never taken from the
 * API: a key the API serves is trusted only if this key signed it.
 */
export function pinnedSealKey(): string {
  const k = setting("VITE_SEAL_VERIFYING_KEY");
  if (!k) throw new Error("This console was built without a seal verifying key, so it cannot encrypt a value.");
  return k;
}

// Loaded on first use: the sealing code is WebAssembly that most pages never need. One import for the page's life.
let sealer: Promise<typeof import("@locksmith/seal")> | undefined;
export const loadSealer = () =>
  (sealer ??= import("@locksmith/seal").catch((e: unknown) => {
    sealer = undefined;
    throw e;
  }));

// Each environment's seal key, fetched once per page. Only its public half and signature are here, and `sealValue`
// checks that signature against the pinned key on every write, so a kept key is trusted no more than a fresh one.
// A failed fetch or write drops it, so a rotated key is fetched again on the next try.
const sealKeys = new Map<string, Promise<SealKey>>();
export function sealKey(pid: string, eid: string): Promise<SealKey> {
  let k = sealKeys.get(eid);
  if (!k) {
    k = api!.getSealKey(pid, eid);
    sealKeys.set(eid, k);
    k.catch(() => sealKeys.delete(eid));
  }
  return k;
}

/**
 * Starts loading what a sealed write needs (the WebAssembly sealer and the environment's seal key) while the person is
 * still typing, so Save only waits for the write itself. Safe to call often; does nothing on sample data.
 */
export function warmSeal(project: string, env: string) {
  if (!api) return;
  try {
    const pid = id("project", project);
    void loadSealer().catch(() => undefined);
    void sealKey(pid, id("env", `${project}/${env}`)).catch(() => undefined);
  } catch {
    // An unknown id is reported by the write itself.
  }
}

/** `secretRef` is the secret's `seal_ref`: the internal id the value is bound to, opaque to the console. */
export async function writeSealed(
  pid: string,
  eid: string,
  secretId: string,
  secretRef: string,
  version: number,
  value: string,
) {
  const verifyingKey = pinnedSealKey();
  const [{ sealValue }, key] = await Promise.all([loadSealer(), sealKey(pid, eid)]);
  try {
    const sealed = await sealValue({
      value,
      verifyingKey,
      key,
      environmentId: eid,
      secretRef,
      version,
    });
    // A known service is detected here, on the plaintext, so the API learns only its id (GW-2).
    const service = detectService(value)?.id;
    const v = await api!.createSealedVersion(pid, eid, secretId, {
      version,
      key_ref: key.key_ref,
      ...sealed,
      ...(service ? { service } : {}),
    });
    return v.version;
  } catch (e) {
    sealKeys.delete(eid);
    throw e;
  }
}
