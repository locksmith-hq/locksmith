// Agents on AWS and Google Cloud with no stored key, against fakes that check every signature and identity token
// (fixtures/clouds.ts). The gateway is the real one: it reaches the clouds by their real names.
import { expect, test } from "../../fixtures/agents";
import { canFakeClouds, startClouds, type Clouds } from "../../fixtures/clouds";
import { Workspace, type Agent } from "../../fixtures/workspace";

test.skip(
  !canFakeClouds,
  "takes port 443 and the clouds' names of the whole machine: only in a cloud sandbox or CI, as root",
);
test.describe.configure({ mode: "default" });

const ROLE = "arn:aws:iam::123456789012:role/reports";
const PROVIDER = "projects/42/locations/global/workloadIdentityPools/locksmith/providers/locksmith";
const TABLES = "https://dynamodb.us-east-1.amazonaws.com/";
const BUCKETS = "https://storage.googleapis.com/storage/v1/b";

let clouds: Clouds;
test.beforeAll(async () => {
  clouds = await startClouds();
});
test.afterAll(() => clouds?.close());

type Answer = { status: number; body: string };
type Call = { method?: string; url: string; headers?: Record<string, string>; body?: string };

/** A cloud role with a binding, and an agent that may use it. */
async function role(w: Workspace, kind: "aws" | "gcp", spec: object = {}) {
  const secret = await w.cloudRole(`${kind.toUpperCase()}_${Math.random().toString(36).slice(2, 8).toUpperCase()}`);
  const own = kind === "aws" ? { role_arn: ROLE, region: "us-east-1", sign_in: "role" } : { provider: PROVIDER };
  const made = await w.call("POST", "/v1/gateway-bindings", {
    kind,
    name: secret.name.toLowerCase().replace("_", "-"),
    spec: { secret_id: secret.id, ...own, ...spec },
  });
  expect(made.status(), await made.text()).toBe(201);
  const agent = await w.agent(secret);
  return { secret, agent, binding: (await made.json()) as { id: string }, send: sender(agent, secret.id) };
}

/** Relays with the key's public id, the way `smith relay --secret-id` does. */
const sender =
  (agent: Agent, secret: string) =>
  async (call: Call): Promise<Answer> => {
    const grants = await fetch(`${clouds.gateway.url}/v1/grants`, {
      headers: { authorization: `Bearer ${agent.token}` },
    });
    const { grants: all } = (await grants.json()) as { grants: { secret_id: string; public_id: string }[] };
    const uuid = all.find((g) => g.public_id === secret)?.secret_id;
    if (!uuid) return { status: 0, body: "no grant yet" };
    const r = await fetch(`${clouds.gateway.url}/v1/relay`, {
      method: "POST",
      headers: { authorization: `Bearer ${agent.token}`, "content-type": "application/json" },
      body: JSON.stringify({ secret_id: uuid, method: "GET", ...call, ...(call.body ? { body: call.body } : {}) }),
    });
    return { status: r.status, body: await r.text() };
  };
const settled = (send: (c: Call) => Promise<Answer>, call: Call, status = 200) =>
  expect
    .poll(
      async () => {
        const a = await send(call);
        return a.status === status ? status : `${a.status} ${a.body.slice(0, 300)}`;
      },
      { timeout: 25_000 },
    )
    .toBe(status);

const listTables: Call = {
  method: "POST",
  url: TABLES,
  headers: { "x-amz-target": "DynamoDB_20120810.ListTables", "content-type": "application/x-amz-json-1.0" },
  body: "{}",
};

test("an agent calls AWS as the role, in its own name, and never sees a credential", async ({ workspace }) => {
  const { secret, agent, send } = await role(workspace, "aws");
  await settled(send, listTables);
  const { externalId, session, policy, role: arn } = clouds.assumed.at(-1)!;
  expect({ externalId, session, arn }).toEqual({
    externalId: secret.id,
    session: expect.stringContaining(agent.uuid.slice(0, 8)),
    arn: ROLE,
  });
  expect(JSON.parse(policy).Statement[1].Effect).toBe("Deny");
  expect(clouds.calls.at(-1)?.principal).toBe(session);
  const echoed = await send({ ...listTables, headers: { ...listTables.headers, "x-echo-credential": "1" } });
  expect(clouds.leaked(echoed.body)).toBe(false);
});

test("the AWS role is used for no other address and no hidden identity", async ({ workspace }) => {
  const { send } = await role(workspace, "aws");
  await settled(send, listTables);
  const before = clouds.calls.length;
  for (const url of [
    "https://example.com/",
    "http://dynamodb.us-east-1.amazonaws.com/",
    "https://dynamodb.us-east-1.amazonaws.com:8443/",
    "https://dynamodb.us-east-1.amazonaws.com.example.com/",
    "https://abc123.execute-api.us-east-1.amazonaws.com/prod",
    "https://dynamodb.cn-north-1.amazonaws.com.cn/",
    "https://user@dynamodb.us-east-1.amazonaws.com/",
    "https://storage.googleapis.com/storage/v1/b",
  ]) {
    const a = await send({ method: "GET", url });
    expect(a.status, url).toBeGreaterThanOrEqual(400);
  }
  expect(clouds.calls.length).toBe(before);
  const own = await send({
    ...listTables,
    headers: {
      ...listTables.headers,
      Authorization: "AWS4-HMAC-SHA256 mine",
      "X-Amz-Security-Token": "mine",
      "X-Amz-Date": "20200101T000000Z",
    },
  });
  expect(own.status, own.body).toBe(200);
});

test("two agents of one role are told apart, and one that loses its access stops at once", async ({ workspace }) => {
  const { secret, agent, send } = await role(workspace, "aws");
  await settled(send, listTables);
  const other = await workspace.agent(secret);
  await settled(sender(other, secret.id), listTables);
  expect(new Set(clouds.calls.slice(-2).map((c) => c.principal)).size).toBe(2);
  const gone = await workspace.call("DELETE", `/v1/agents/${agent.id}/grants/${agent.grants[secret.name]}`);
  expect(gone.ok(), await gone.text()).toBe(true);
  await expect.poll(async () => (await send(listTables)).status, { timeout: 20_000 }).not.toBe(200);
});

test("what AWS refuses is said to the agent, with no AWS text", async ({ workspace }) => {
  const { send } = await role(workspace, "aws");
  clouds.refuse.aws = 403;
  try {
    await settled(send, listTables, 502);
    const a = await send(listTables);
    expect(a.body).toContain("role_refused");
  } finally {
    delete clouds.refuse.aws;
  }
  await settled(send, listTables);
});

test("an agent calls Google with the workspace's own identity, and never sees a token", async ({ workspace }) => {
  const { secret, send } = await role(workspace, "gcp");
  clouds.trust.subjects.add(secret.id);
  try {
    await settled(send, { url: BUCKETS });
    expect(clouds.subjects.at(-1)).toBe(secret.id);
    expect(clouds.calls.at(-1)).toMatchObject({ host: "storage.googleapis.com", method: "GET", principal: secret.id });
    const echoed = await send({ url: BUCKETS, headers: { "x-echo-credential": "1", authorization: "Bearer mine" } });
    expect(clouds.leaked(echoed.body)).toBe(false);
    // Another cloud role of the same workspace is another subject: this provider doesn't let it in.
    const other = await role(workspace, "gcp");
    await settled(other.send, { url: BUCKETS }, 502);
    const a = await other.send({ url: BUCKETS });
    expect(a.body).toContain("gcp_refused");
  } finally {
    clouds.trust.subjects.clear();
  }
});

test("Google calls run as the service account the binding names", async ({ workspace }) => {
  const account = "reports@acme-prod.iam.gserviceaccount.com";
  const { send } = await role(workspace, "gcp", { service_account: account });
  await settled(send, { url: BUCKETS });
  expect(clouds.calls.at(-1)?.principal).toBe(account);
});

test("calls that would answer a Google credential, or hide another call, are refused before they leave", async ({
  workspace,
}) => {
  const { send } = await role(workspace, "gcp");
  await settled(send, { url: BUCKETS });
  const before = clouds.calls.length;
  const post = (url: string, headers?: Record<string, string>): Call => ({
    method: "POST",
    url,
    body: "{}",
    ...(headers ? { headers } : {}),
  });
  for (const call of [
    post(
      "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b.iam.gserviceaccount.com:generateAccessToken",
    ),
    post("https://sts.googleapis.com/v1/token"),
    post("https://us-central1-sts.googleapis.com/v1/token"),
    post("https://iam.googleapis.com/v1/projects/p/serviceAccounts/a/keys"),
    post("https://iam.googleapis.com/v1/projects/p/serviceAccounts/a%3AsignJwt"),
    post("https://storage.googleapis.com/storage/v1/projects/p/hmacKeys?serviceAccountEmail=a"),
    post("https://storage.googleapis.com/?Action=CreateAccessKey"),
    post("https://storage.googleapis.com/batch/storage/v1"),
    post("https://storage.googleapis.com//batch/storage/v1"),
    post("https://bigquery.googleapis.com/$rpc/google.iam.admin.v1.IAM/SignJwt"),
    post(BUCKETS, { "X-HTTP-Method-Override": "DELETE" }),
    post(BUCKETS, { x_http_method_override: "DELETE" }),
    { url: "https://storage.googleapis.com.example.com/" },
    { url: "https://www.google.com/" },
    { url: "http://storage.googleapis.com/storage/v1/b" },
    { url: "https://dynamodb.us-east-1.amazonaws.com/" },
  ]) {
    const a = await send(call);
    expect(a.status, `${call.method} ${call.url}`).toBeGreaterThanOrEqual(400);
  }
  expect(clouds.calls.length).toBe(before);
});

test("an agent is handed a Google token only when the binding and its grant both say so", async ({ workspace }) => {
  const account = "deploy@acme-prod.iam.gserviceaccount.com";
  const ask = async (agent: Agent, more: object = {}) => {
    const r = await fetch(`${clouds.gateway.url}/v1/gcp/credentials`, {
      method: "POST",
      headers: { authorization: `Bearer ${agent.token}`, "content-type": "application/json" },
      body: JSON.stringify(more),
    });
    return { status: r.status, body: (await r.json()) as Record<string, string> };
  };
  const delegate = (agent: Agent, secret_id: string, actions = ["*"]) =>
    workspace.call("POST", `/v1/agents/${agent.id}/grants`, {
      secret_id,
      mode: "delegate",
      scope: { actions, resources: ["*"] },
    });
  const { secret, agent: relays, send } = await role(workspace, "gcp", { service_account: account, vend: true });
  await settled(send, { url: BUCKETS });
  expect((await ask(relays)).status, "a grant that only relays").toBe(403);

  const holds = await workspace.agent();
  const given = await delegate(holds, secret.id);
  expect(given.status(), await given.text()).toBe(201);
  await expect.poll(async () => (await ask(holds)).status, { timeout: 25_000 }).toBe(200);
  const { body } = await ask(holds);
  expect(body).toMatchObject({ token_type: "Bearer", service_account: account });
  expect(clouds.leaked(body.access_token!)).toBe(true); // the account's token, as asked

  const part = await workspace.agent();
  expect((await delegate(part, secret.id, ["storage.objects.get"])).status()).toBe(201);
  await expect.poll(async () => (await ask(part)).body.error, { timeout: 25_000 }).toBe("grant_not_enforceable");
  const closed = await role(workspace, "gcp", { service_account: account });
  const hopeful = await workspace.agent();
  expect((await delegate(hopeful, closed.secret.id)).status()).toBe(201);
  // Not `no_grant`: the grant has arrived, and the binding refuses.
  await expect.poll(async () => (await ask(hopeful)).body.error, { timeout: 25_000 }).toBe("vend_disabled");

  const { id } = (await given.json()) as { id: string };
  expect((await workspace.call("DELETE", `/v1/agents/${holds.id}/grants/${id}`)).ok()).toBe(true);
  await expect.poll(async () => (await ask(holds)).status, { timeout: 25_000 }).toBe(403);
});

test("one workspace can't use another's cloud role", async ({ workspace, api }) => {
  const mine = await role(workspace, "aws");
  await settled(mine.send, listTables);
  const theirs = await Workspace.create(api);
  const taken = await theirs.call("POST", "/v1/gateway-bindings", {
    kind: "aws",
    name: "taken",
    spec: { secret_id: mine.secret.id, role_arn: ROLE, region: "us-east-1", sign_in: "role" },
  });
  expect(taken.status()).toBeGreaterThanOrEqual(400);
  // The same ARN with a cloud role of their own comes with their own external id, which the role does not trust.
  const own = await role(theirs, "aws");
  clouds.trust.externalIds.add(mine.secret.id);
  try {
    await settled(own.send, listTables, 502);
  } finally {
    clouds.trust.externalIds.clear();
  }
});
