// Before a run: make sure each parallel worker has its own verified user in the local Keycloak, so tests running at
// the same time never share a workspace. Uses the compose Keycloak's dev-only admin (infra/compose/compose.yaml) on
// its loopback port; a user who already exists is kept as they are.
import type { FullConfig } from "@playwright/test";
import { workerEmail, WORKER_PASSWORD } from "../fixtures/users";
import { DEV } from ".";

const keycloak = DEV.keycloak;

export default async function globalSetup(config: FullConfig) {
  const token = await adminToken();
  for (let i = 1; i < config.workers; i++) {
    const email = workerEmail(i);
    const r = await fetch(`${keycloak}/admin/realms/locksmith/users`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({
        username: email,
        email,
        emailVerified: true,
        enabled: true,
        firstName: "Alice",
        lastName: `Worker ${i}`,
        credentials: [{ type: "password", value: WORKER_PASSWORD, temporary: false }],
      }),
    });
    if (r.status !== 201 && r.status !== 409)
      throw new Error(`Keycloak refused ${email}: ${r.status} ${await r.text()}`);
  }
}

async function adminToken(): Promise<string> {
  const r = await fetch(`${keycloak}/realms/master/protocol/openid-connect/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      client_id: "admin-cli",
      username: "admin",
      password: "admin-dev-only",
    }),
  });
  if (!r.ok) throw new Error(`Keycloak admin sign-in failed: ${r.status} (is \`just e2e-web\` running the stack?)`);
  return ((await r.json()) as { access_token: string }).access_token;
}
