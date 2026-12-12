/**
 * Release toggles: hide a page or a control until its work ships, then switch it on without a deploy.
 *
 * The console reads every flag once when it opens a real workspace (`GET /v1/flags`). A flag that is off, missing or
 * could not be read uses the default written at the call site, so on a build with no flag store (self-hosted, local
 * sample data) every flag is exactly its code default.
 */

/** The flags the API reported, by key; empty until it answers. */
export const liveFlags = new Map<string, unknown>();

/** Takes the API's answer; an answer it cannot read leaves every flag on its code default. */
export function setLiveFlags(answer: { flags: Record<string, { result?: unknown }> } | null) {
  liveFlags.clear();
  for (const [key, flag] of Object.entries(answer?.flags ?? {})) {
    if (flag.result !== null && flag.result !== undefined) liveFlags.set(key, flag.result);
  }
}

/** The flag's value when the API served one of the same type as `fallback`, else `fallback`. */
export function flagValue<T extends boolean | string | number>(key: string, fallback: T): T {
  const served = liveFlags.get(key);
  return typeof served === typeof fallback ? (served as T) : fallback;
}

/**
 * True when the release toggle `key` is on; `fallback` is the answer with no store, or when the flag is off. Flags are
 * read when the console opens a workspace, so a component can call this while rendering.
 */
export const flagOn = (key: string, fallback = false) => flagValue(key, fallback);
