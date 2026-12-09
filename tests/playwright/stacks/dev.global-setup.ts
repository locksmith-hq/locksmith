// Before a run: make sure each parallel worker has its own verified user in the local Keycloak, so tests running at
// the same time never share a workspace. A user who already exists is kept as they are.
import type { FullConfig } from "@playwright/test";
import { adminToken, createUser } from "../fixtures/keycloak";
import { workerEmail, WORKER_PASSWORD } from "../fixtures/users";

export default async function globalSetup(config: FullConfig) {
  const token = await adminToken();
  for (let i = 1; i < config.workers; i++) await createUser(workerEmail(i), WORKER_PASSWORD, `Worker ${i}`, token);
}
