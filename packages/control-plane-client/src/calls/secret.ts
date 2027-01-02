// Secrets, their versions, bindings and share links.
import type {
  AwsRoleSetup,
  BindingSummary,
  DatabaseAccount,
  GatewayBinding,
  GatewayBindingUpdate,
  GcpAccessSetup,
  NewGatewayBinding,
  NewSealedVersion,
  NewSecret,
  NewShare,
  OpenedShare,
  SealKey,
  Secret,
  SecretUsage,
  SecretVersion,
  Share,
} from "../types";
import type { Http } from "../http";

export interface SecretCalls {
  /**
   * Share links: every one for workspace owners and admins, a project's for its admins, the caller's own for anyone
   * else. With `projectId`, only that project's links.
   */
  listShares(projectId?: string): Promise<Share[]>;
  /** Make a share link. The body carries only sealed blobs, the link's public key and a lookup, never the link. */
  createShare(body: NewShare): Promise<Share>;
  revokeShare(shareId: string): Promise<void>;
  /** Whether the link still opens: rejects with a `404` when it does not. Counts no view (no sign-in needed). */
  checkShare(lookup: string): Promise<void>;
  /** The link's page: counts a view (no sign-in needed). */
  openShare(lookup: string): Promise<OpenedShare>;
  /**
   * Secret metadata, plus browser-sealed writes. The client has no method that sends or reads a plaintext value: a
   * new version is sealed before it reaches here ([`createSealedVersion`]).
   */
  listSecrets(projectId: string, envId: string): Promise<Secret[]>;
  /** The secrets (names and metadata) of every environment the caller may open, in a few large pages. */
  listAllSecrets(): Promise<Secret[]>;
  getSecret(projectId: string, envId: string, secretId: string): Promise<Secret>;
  /** What the AWS role behind a cloud role must trust, and the template that makes it. */
  getSecretAwsRole(projectId: string, envId: string, secretId: string): Promise<AwsRoleSetup>;
  /** The gateway assumes the AWS role once, for a cloud role, and saves nothing. Returns the account it reached. */
  testSecretAwsRole(
    projectId: string,
    envId: string,
    secretId: string,
    role: { role_arn: string; region: string },
  ): Promise<{ account_id: string }>;
  /** What a Google Cloud project must trust to let agents in with a cloud role. */
  getSecretGcpAccess(projectId: string, envId: string, secretId: string): Promise<GcpAccessSetup>;
  /** The gateway signs in to Google Cloud once, for a cloud role, and saves nothing. Returns the project it reached. */
  testSecretGcpAccess(
    projectId: string,
    envId: string,
    secretId: string,
    access: { provider: string; service_account?: string },
  ): Promise<{ project_number: string }>;
  listSecretVersions(projectId: string, envId: string, secretId: string): Promise<SecretVersion[]>;
  /** Bring back an older version's value as a new version on top (the gateway re-seals it; no value passes here). */
  restoreSecretVersion(projectId: string, envId: string, secretId: string, version: number): Promise<SecretVersion>;
  createSecret(projectId: string, envId: string, body: NewSecret): Promise<Secret>;
  deleteSecret(projectId: string, envId: string, secretId: string): Promise<void>;
  /** What uses a secret (MCP servers, bindings, integrations, grants, shares), to confirm a delete knowingly. */
  listSecretUsages(projectId: string, envId: string, secretId: string): Promise<SecretUsage[]>;
  getSealKey(projectId: string, envId: string): Promise<SealKey>;
  createSealedVersion(
    projectId: string,
    envId: string,
    secretId: string,
    body: NewSealedVersion,
  ): Promise<SecretVersion>;
  /** The gateway's bindings for the org, non-secret fields only. */
  listBindings(): Promise<BindingSummary[]>;
  /** The org's gateway bindings, by name (the shared gateway reads them). */
  listGatewayBindings(): Promise<GatewayBinding[]>;
  createGatewayBinding(body: NewGatewayBinding): Promise<GatewayBinding>;
  replaceGatewayBinding(bindingId: string, body: GatewayBindingUpdate): Promise<GatewayBinding>;
  deleteGatewayBinding(bindingId: string): Promise<void>;
  /** The gateway signs in to a saved database once and says what its user may do. */
  testGatewayBinding(bindingId: string): Promise<DatabaseAccount>;
}

export const secretCalls = ({ all, c, q, run }: Http): SecretCalls => ({
  listShares: async (project_id) =>
    (
      await run(
        c.GET("/v1/shares", {
          params: { query: project_id ? { project_id } : {} },
        }),
      )
    ).items,
  createShare: (body) => run(c.POST("/v1/shares", { body })),
  revokeShare: async (share_id) => {
    await run(c.DELETE("/v1/shares/{share_id}", { params: { path: { share_id } } }));
  },
  checkShare: async (lookup) => {
    await run(c.POST("/v1/shares/check", { body: { lookup } }));
  },
  openShare: (lookup) => run(c.POST("/v1/shares/open", { body: { lookup } })),
  listAllSecrets: () => all((cursor) => run(c.GET("/v1/secrets", { params: { query: q(cursor) } }))),
  listSecrets: (project_id, environment_id) =>
    all((cursor) =>
      run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets", {
          params: {
            path: { project_id, environment_id },
            query: q(cursor),
          },
        }),
      ),
    ),
  getSecret: (project_id, environment_id, secret_id) =>
    run(
      c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}", {
        params: { path: { project_id, environment_id, secret_id } },
      }),
    ),
  getSecretAwsRole: (project_id, environment_id, secret_id) =>
    run(
      c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/aws-role", {
        params: { path: { project_id, environment_id, secret_id } },
      }),
    ),
  testSecretAwsRole: (project_id, environment_id, secret_id, body) =>
    run(
      c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/aws-role/test", {
        params: { path: { project_id, environment_id, secret_id } },
        body,
      }),
    ),
  getSecretGcpAccess: (project_id, environment_id, secret_id) =>
    run(
      c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/gcp-access", {
        params: { path: { project_id, environment_id, secret_id } },
      }),
    ),
  testSecretGcpAccess: (project_id, environment_id, secret_id, body) =>
    run(
      c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/gcp-access/test", {
        params: { path: { project_id, environment_id, secret_id } },
        body,
      }),
    ),
  listSecretVersions: async (project_id, environment_id, secret_id) =>
    (
      await run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions", {
          params: { path: { project_id, environment_id, secret_id } },
        }),
      )
    ).items,
  restoreSecretVersion: (project_id, environment_id, secret_id, version) =>
    run(
      c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions/{version}/restore", {
        params: {
          path: { project_id, environment_id, secret_id, version },
        },
      }),
    ),
  createSecret: (project_id, environment_id, body) =>
    run(
      c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets", {
        params: { path: { project_id, environment_id } },
        body,
      }),
    ),
  deleteSecret: (project_id, environment_id, secret_id) =>
    run(
      c.DELETE("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}", {
        params: { path: { project_id, environment_id, secret_id } },
      }),
    ),
  listSecretUsages: async (project_id, environment_id, secret_id) =>
    (
      await run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/usages", {
          params: { path: { project_id, environment_id, secret_id } },
        }),
      )
    ).items,
  getSealKey: (project_id, environment_id) =>
    run(
      c.GET("/v1/projects/{project_id}/environments/{environment_id}/seal-key", {
        params: { path: { project_id, environment_id } },
      }),
    ),
  createSealedVersion: (project_id, environment_id, secret_id, body) =>
    run(
      c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/sealed-versions", {
        params: { path: { project_id, environment_id, secret_id } },
        body,
      }),
    ),
  listBindings: async () => (await run(c.GET("/v1/bindings"))).items,
  listGatewayBindings: async () =>
    (await all((cursor) => run(c.GET("/v1/gateway-bindings", { params: { query: q(cursor) } })))).sort((a, b) =>
      a.name.localeCompare(b.name),
    ),
  createGatewayBinding: (body) => run(c.POST("/v1/gateway-bindings", { body })),
  replaceGatewayBinding: (binding_id, body) =>
    run(
      c.PUT("/v1/gateway-bindings/{binding_id}", {
        params: { path: { binding_id } },
        body,
      }),
    ),
  deleteGatewayBinding: async (binding_id) => {
    await run(
      c.DELETE("/v1/gateway-bindings/{binding_id}", {
        params: { path: { binding_id } },
      }),
    );
  },
  testGatewayBinding: (binding_id) =>
    run(
      c.POST("/v1/gateway-bindings/{binding_id}/test", {
        params: { path: { binding_id } },
      }),
    ),
});
