// Connections to other providers, and the syncs through them.
import type {
  AwsRoleSetup,
  Connection,
  ConnectionChoice,
  ConnectionUpdate,
  GcpServiceAccountSetup,
  GithubAppSetupStarted,
  GithubAppStatus,
  ImportResult,
  IntegrationProvider,
  NewConnection,
  NewIntegrationCredential,
  NewSync,
  OAuthFlow,
  OAuthFlowStarted,
  SealKey,
  Sync,
  SyncUpdate,
} from "../types";
import type { Http } from "../http";

export interface IntegrationCalls {
  /** The systems Locksmith can connect to. */
  listIntegrationProviders(): Promise<IntegrationProvider[]>;
  /** A project's connections (those who manage the project). */
  listConnections(projectId: string): Promise<Connection[]>;
  /** Every connection of the workspace, with a project or without (owners and admins). */
  listWorkspaceConnections(): Promise<Connection[]>;
  /** Without a `project_id` the connection belongs to the workspace (owners and admins). */
  createConnection(body: NewConnection): Promise<Connection>;
  updateConnection(connectionId: string, body: ConnectionUpdate): Promise<Connection>;
  /** What a sync's target field may name, listed by the provider through the connection (its `options`). */
  /** `repository` (`owner/name`) is for the field `environment` of a GitHub connection. */
  connectionOptions(connectionId: string, field: string, repository?: string): Promise<ConnectionChoice[]>;
  /** Check now: the gateway signs in with the saved connection; a refused sign-in comes back as status `failing`. */
  checkConnection(connectionId: string): Promise<Connection>;
  /**
   * Sets the other projects whose syncs may use the connection (managers of its project and of each one), and with
   * `allProjects` whether every project of the workspace may (owners and admins only).
   */
  shareConnection(connectionId: string, projectIds: string[], allProjects?: boolean): Promise<Connection>;
  /**
   * Stores a token typed in the connect dialog, sealed in this browser to the workspace's own seal key (see
   * `getProjectIntegrationSealKey`). Returns its `credential_ref`, which a connection's secret sign-in field names (`{ credential_ref }`).
   */
  createIntegrationCredential(projectId: string, body: NewIntegrationCredential): Promise<string>;
  /** The workspace's own seal key, which every connection's sign-in is sealed to (owners and admins). */
  getWorkspaceSealKey(): Promise<SealKey>;
  /** The same key, for those who manage this project. */
  getProjectIntegrationSealKey(projectId: string): Promise<SealKey>;
  createWorkspaceIntegrationCredential(body: NewIntegrationCredential): Promise<string>;
  /** The providers this install can sign in to with OAuth (an OAuth app is set up on its gateway). */
  listOAuthApps(): Promise<string[]>;
  /** Starts an OAuth sign-in for a project's connection. */
  startOAuthFlow(projectId: string, provider: string): Promise<OAuthFlowStarted>;
  /** The same for a global connection, which has no project. */
  startWorkspaceOAuthFlow(provider: string): Promise<OAuthFlowStarted>;
  /** How a sign-in this user started went. */
  getOAuthFlow(flowId: string): Promise<OAuthFlow>;
  /** What a role for an AWS connection must trust (the gateway's identity, this workspace as external id). */
  getAwsRole(): Promise<AwsRoleSetup>;
  /** What a service account for a Google Cloud connection must be named, and whom it must trust. */
  getGcpServiceAccount(): Promise<GcpServiceAccountSetup>;
  /** The install's GitHub App, and whether one can be made here (owners and admins). */
  getGithubApp(): Promise<GithubAppStatus>;
  /** Starts making the install's own GitHub App, in `organization` or the creator's own account. */
  startGithubAppSetup(organization?: string): Promise<GithubAppSetupStarted>;
  /** Removes the connection and its syncs; what they wrote stays in the other system. */
  deleteConnection(connectionId: string): Promise<void>;
  /** A project's syncs with their last run (those who manage the project). */
  listSyncs(projectId: string): Promise<Sync[]>;
  createSync(body: NewSync): Promise<Sync>;
  updateSync(syncId: string, body: SyncUpdate): Promise<Sync>;
  /** Removes a sync; with `removeKeys` the gateway first deletes every key it wrote in the other system. */
  deleteSync(syncId: string, removeKeys?: boolean): Promise<void>;
  /** Runs a sync now through the gateway; the answer carries the run's state and counts. */
  runSync(syncId: string): Promise<Sync>;
  /** Copies the keys the sync's place in the other system holds into its environment, sealed by the gateway. */
  importSync(syncId: string, overwrite: boolean): Promise<ImportResult>;
}

export const integrationCalls = ({ c, run }: Http): IntegrationCalls => ({
  listIntegrationProviders: async () => (await run(c.GET("/v1/integrations/providers"))).items,
  listConnections: async (project_id) =>
    (
      await run(
        c.GET("/v1/projects/{project_id}/connections", {
          params: { path: { project_id } },
        }),
      )
    ).items,
  listWorkspaceConnections: async () => (await run(c.GET("/v1/connections"))).items,
  getWorkspaceSealKey: () => run(c.GET("/v1/integrations/seal-key")),
  getProjectIntegrationSealKey: (project_id) =>
    run(
      c.GET("/v1/projects/{project_id}/integration-seal-key", {
        params: { path: { project_id } },
      }),
    ),
  createWorkspaceIntegrationCredential: async (body) =>
    (await run(c.POST("/v1/integrations/credentials", { body }))).credential_ref,
  startWorkspaceOAuthFlow: (provider) => run(c.POST("/v1/integrations/oauth-flows", { body: { provider } })),
  createConnection: (body) => run(c.POST("/v1/connections", { body })),
  updateConnection: (connection_id, body) =>
    run(
      c.PATCH("/v1/connections/{connection_id}", {
        params: { path: { connection_id } },
        body,
      }),
    ),
  connectionOptions: async (connection_id, field, repository) =>
    (
      await run(
        c.GET("/v1/connections/{connection_id}/options/{field}", {
          params: {
            path: { connection_id, field },
            query: repository ? { repository } : {},
          },
        }),
      )
    ).items,
  checkConnection: (connection_id) =>
    run(
      c.POST("/v1/connections/{connection_id}/check", {
        params: { path: { connection_id } },
      }),
    ),
  shareConnection: (connection_id, project_ids, all_projects) =>
    run(
      c.PUT("/v1/connections/{connection_id}/projects", {
        params: { path: { connection_id } },
        body: all_projects === undefined ? { project_ids } : { project_ids, all_projects },
      }),
    ),
  listOAuthApps: async () => (await run(c.GET("/v1/integrations/oauth-apps"))).providers,
  startOAuthFlow: (project_id, provider) =>
    run(
      c.POST("/v1/projects/{project_id}/oauth-flows", {
        params: { path: { project_id } },
        body: { provider },
      }),
    ),
  getOAuthFlow: (flow_id) =>
    run(
      c.GET("/v1/integrations/oauth-flows/{flow_id}", {
        params: { path: { flow_id } },
      }),
    ),
  getAwsRole: () => run(c.GET("/v1/integrations/aws-role")),
  getGcpServiceAccount: () => run(c.GET("/v1/integrations/gcp-service-account")),
  getGithubApp: () => run(c.GET("/v1/integrations/github-app")),
  startGithubAppSetup: (organization) =>
    run(
      c.POST("/v1/integrations/github-app/setups", {
        body: organization ? { organization } : {},
      }),
    ),
  createIntegrationCredential: async (project_id, body) =>
    (
      await run(
        c.POST("/v1/projects/{project_id}/integration-credentials", {
          params: { path: { project_id } },
          body,
        }),
      )
    ).credential_ref,
  deleteConnection: async (connection_id) => {
    await run(
      c.DELETE("/v1/connections/{connection_id}", {
        params: { path: { connection_id } },
      }),
    );
  },
  listSyncs: async (project_id) =>
    (
      await run(
        c.GET("/v1/projects/{project_id}/syncs", {
          params: { path: { project_id } },
        }),
      )
    ).items,
  createSync: (body) => run(c.POST("/v1/syncs", { body })),
  updateSync: (sync_id, body) => run(c.PATCH("/v1/syncs/{sync_id}", { params: { path: { sync_id } }, body })),
  deleteSync: async (sync_id, removeKeys) => {
    await run(
      c.DELETE("/v1/syncs/{sync_id}", {
        params: {
          path: { sync_id },
          query: removeKeys ? { remove_keys: true } : {},
        },
      }),
    );
  },
  runSync: (sync_id) => run(c.POST("/v1/syncs/{sync_id}/run", { params: { path: { sync_id } } })),
  importSync: (sync_id, overwrite) =>
    run(
      c.POST("/v1/syncs/{sync_id}/import", {
        params: { path: { sync_id } },
        body: { overwrite },
      }),
    ),
});
