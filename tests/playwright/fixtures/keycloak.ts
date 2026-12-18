// The compose Keycloak's dev-only admin (infra/compose/compose.yaml) on its loopback port: makes users for tests.
import { DEV } from "../stacks";

const keycloak = DEV.keycloak;

/** A verified user in the local realm, with this password. A user who already exists is kept as they are. */
export async function createUser(email: string, password: string, lastName: string, token?: string) {
  const r = await fetch(`${keycloak}/admin/realms/locksmith/users`, {
    method: "POST",
    headers: { authorization: `Bearer ${token ?? (await adminToken())}`, "content-type": "application/json" },
    body: JSON.stringify({
      username: email,
      email,
      emailVerified: true,
      enabled: true,
      firstName: "Alice",
      lastName,
      credentials: [{ type: "password", value: password, temporary: false }],
    }),
  });
  if (r.status !== 201 && r.status !== 409) throw new Error(`Keycloak refused ${email}: ${r.status} ${await r.text()}`);
}

/**
 * Puts a new Keycloak user in place of the one with `email`: the same verified address under a new subject. To the API
 * this is what a second provider is (a Cognito pool makes one user per provider): another identity with the person's
 * verified email.
 */
export async function replaceUser(email: string, password: string, lastName: string) {
  const token = await adminToken();
  const auth = { authorization: `Bearer ${token}` };
  const found = await fetch(`${keycloak}/admin/realms/locksmith/users?exact=true&email=${encodeURIComponent(email)}`, {
    headers: auth,
  });
  for (const u of (await found.json()) as { id: string }[]) {
    const r = await fetch(`${keycloak}/admin/realms/locksmith/users/${u.id}`, { method: "DELETE", headers: auth });
    if (!r.ok) throw new Error(`Keycloak kept ${email}: ${r.status}`);
  }
  await createUser(email, password, lastName, token);
}

export async function adminToken(): Promise<string> {
  const r = await fetch(`${keycloak}/realms/master/protocol/openid-connect/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      client_id: "admin-cli",
      username: "admin",
      password: "admin-dev-only",
    }),
  });
  if (!r.ok) throw new Error(`Keycloak admin sign-in failed: ${r.status} (is \`just e2e\` running the stack?)`);
  return ((await r.json()) as { access_token: string }).access_token;
}
