// The users tests sign in as on the dev stack. Dev-only passwords, not secrets.
export const WORKER_PASSWORD = "alice-dev-only";

/** Worker 0 is the realm's alice (infra/compose/keycloak/locksmith-realm.json); the others are alice-<n>. */
export function workerEmail(index: number): string {
  return index === 0 ? "alice@locksmith.test" : `alice-${index}@locksmith.test`;
}

/**
 * The users tests sign in as. `alice` is this worker's own verified user (worker 0 is the realm's alice, the
 * others are made by stacks/dev.global-setup.ts), so parallel tests never share a workspace. Bob is the realm's
 * unverified user (infra/compose/keycloak/locksmith-realm.json).
 */
export const USERS = {
  alice: { email: workerEmail(Number(process.env.TEST_PARALLEL_INDEX ?? 0)), password: WORKER_PASSWORD },
  bob: { email: "bob@locksmith.test", password: "bob-dev-only" },
} as const;

export type User = keyof typeof USERS;
