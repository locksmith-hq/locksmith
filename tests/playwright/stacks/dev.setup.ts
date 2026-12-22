// Before the console projects (`web`, `mobile`): make sure each parallel worker has its own verified user in the local
// Keycloak, so tests running at the same time never share a workspace. A user who already exists is kept as they are.
// A setup project (Playwright's recommendation over a global setup): it shows in the report, and the backend projects,
// which do not depend on it, run without waiting for Keycloak.
import { test as setup } from "@playwright/test";
import { adminToken, createUser } from "../fixtures/keycloak";
import { workerEmail, WORKER_PASSWORD } from "../fixtures/users";

setup("a Keycloak user for each worker", async () => {
  const token = await adminToken();
  for (let i = 1; i < setup.info().config.workers; i++)
    await createUser(workerEmail(i), WORKER_PASSWORD, `Worker ${i}`, token);
});
