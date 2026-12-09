// What the "before" spec made on the old release, for the "after" spec to find on the new one. The file
// (UPGRADE_STATE) holds names and links only; the secret's value comes from UPGRADE_SECRET_VALUE and is never written.
import { readFileSync, writeFileSync } from "node:fs";

export type Made = {
  owner: string;
  project: string;
  env: string;
  secret: string;
  /** An invite made before the upgrade and not answered yet. */
  invite: string;
  invitee: string;
};

function path(): string {
  const p = process.env.UPGRADE_STATE;
  if (!p) throw new Error("UPGRADE_STATE: the file the before and after specs share (scripts/upgrade-smoke.sh)");
  return p;
}

export function secretValue(): string {
  const v = process.env.UPGRADE_SECRET_VALUE;
  if (!v) throw new Error("UPGRADE_SECRET_VALUE: the value the before spec saves (scripts/upgrade-smoke.sh)");
  return v;
}

export const save = (made: Made) => writeFileSync(path(), JSON.stringify(made));
export const load = (): Made => JSON.parse(readFileSync(path(), "utf8")) as Made;
