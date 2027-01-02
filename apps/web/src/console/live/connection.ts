// Connections, syncs, clusters and service accounts.
import type {
  AwsRoleSetup,
  Connection,
  ConnectionChoice,
  ConnectionUpdate,
  GcpServiceAccountSetup,
  GithubAppSetupStarted,
  GithubAppStatus,
  IntegrationProvider,
  NewConnection,
  NewSync,
  OAuthFlow,
  OAuthFlowStarted,
  ServiceAccount,
  ServiceAccountTrust,
  Sync,
  Trusted,
} from "@locksmith/control-plane-client";
import { api, id, type AccountAccess, type GiveAccountAccess, type LiveCluster } from "./ids";
import { loadSealer, pinnedSealKey } from "./seal";
import { envName, toAccountAccess } from "./views";
import { agentAddresses } from "../agentLogin";
import { withFreshCode } from "../stepUp";

export const connectionChanges = {
  /** The systems Locksmith can sync to. */
  listIntegrationProviders(): Promise<IntegrationProvider[]> {
    return api!.listIntegrationProviders();
  },
  /** A project's connections; secret sign-in fields name secrets by id. */
  listConnections(project: string): Promise<Connection[]> {
    return api!.listConnections(id("project", project));
  },
  /** Every connection of the workspace, with a project or without (owners and admins). */
  listWorkspaceConnections(): Promise<Connection[]> {
    return api!.listWorkspaceConnections();
  },
  /** `project` is null for a global connection, which every project may use (owners and admins). */
  createConnection(project: string | null, body: Omit<NewConnection, "project_id">): Promise<Connection> {
    return api!.createConnection(project === null ? body : { ...body, project_id: id("project", project) });
  },
  /**
   * Seals a token typed in a connect dialog in this browser and stores it, for one project's connections or (null) a
   * global one. Returns the ref a connection's secret sign-in field names it with (`{ credential_ref }`). It is sealed
   * like a secret's first version, to the workspace's own key and never an environment's, and bound to a fresh ref, so
   * only the gateway opens it.
   */
  async sealConnectionToken(project: string | null, value: string): Promise<string> {
    const verifyingKey = pinnedSealKey();
    const pid = project === null ? null : id("project", project);
    const [{ sealValue, newBindRef }, key] = await Promise.all([
      loadSealer(),
      pid === null ? api!.getWorkspaceSealKey() : api!.getProjectIntegrationSealKey(pid),
    ]);
    // The key's signature covers both refs: the workspace's own key names the workspace twice, never an environment.
    if (key.environment_ref !== key.org_ref) throw new Error("This is not the workspace's seal key.");
    const credentialRef = newBindRef();
    const sealed = await sealValue({
      value,
      verifyingKey,
      key,
      environmentId: key.environment_id,
      secretRef: credentialRef,
      version: 1,
    });
    const body = {
      credential_ref: credentialRef,
      key_ref: key.key_ref,
      ...sealed,
    };
    return pid === null ? api!.createWorkspaceIntegrationCredential(body) : api!.createIntegrationCredential(pid, body);
  },
  /**
   * The hash of the workspace's seal key, which a scan workflow names so its job seals found keys to that key and to no
   * other. Rejects when the key is not the workspace's or the pinned signer did not sign it.
   */
  async scanSealKeyDigest(): Promise<string> {
    const verifyingKey = pinnedSealKey();
    const [{ sealKeyDigest }, key] = await Promise.all([loadSealer(), api!.getWorkspaceSealKey()]);
    if (key.environment_ref !== key.org_ref) throw new Error("This is not the workspace's seal key.");
    return sealKeyDigest(verifyingKey, key);
  },
  /** The providers a connection can sign in to with OAuth here (an OAuth app is set up on the gateway). */
  listOAuthApps(): Promise<string[]> {
    return api!.listOAuthApps();
  },
  /**
   * Starts an OAuth sign-in for a connection of this project (null: of the workspace). The gateway seals the token set
   * it gets to the same key a typed token is sealed to, so the API and this browser never see it.
   */
  async startOAuthSignIn(project: string | null, provider: string): Promise<OAuthFlowStarted> {
    return project === null
      ? api!.startWorkspaceOAuthFlow(provider)
      : api!.startOAuthFlow(id("project", project), provider);
  },
  /** How an OAuth sign-in this user started went. */
  oauthSignIn(flowId: string): Promise<OAuthFlow> {
    return api!.getOAuthFlow(flowId);
  },
  /** What a role for an AWS connection must trust, and the template that makes it. */
  awsRole(): Promise<AwsRoleSetup> {
    return api!.getAwsRole();
  },
  /** What a service account for a Google Cloud connection must be named, and whom it must trust. */
  gcpServiceAccount(): Promise<GcpServiceAccountSetup> {
    return api!.getGcpServiceAccount();
  },
  /** The install's GitHub App (owners and admins). */
  githubApp(): Promise<GithubAppStatus> {
    return api!.getGithubApp();
  },
  /** Start making the install's own GitHub App. */
  startGithubAppSetup(organization?: string): Promise<GithubAppSetupStarted> {
    return api!.startGithubAppSetup(organization);
  },
  /** Save a connection's settings again: an owner's or admin's save lets its syncs reach the install's internal hosts. */
  updateConnection(connectionId: string, body: ConnectionUpdate): Promise<Connection> {
    return api!.updateConnection(connectionId, body);
  },
  deleteConnection(connectionId: string): Promise<void> {
    return api!.deleteConnection(connectionId);
  },
  /**
   * Shares a connection with these projects (by the console's names), in place of the ones it had. `keep` are API ids
   * it stays shared with as they are: projects this console does not know by name.
   */
  shareConnection(
    connectionId: string,
    projects: string[],
    keep: string[] = [],
    allProjects?: boolean,
  ): Promise<Connection> {
    return api!.shareConnection(connectionId, [...keep, ...projects.map((p) => id("project", p))], allProjects);
  },
  /** Check now: signs in with the saved connection and returns it with its new status. */
  checkConnection(connectionId: string): Promise<Connection> {
    return api!.checkConnection(connectionId);
  },
  /** A picker's choices for a sync's target field, listed through the connection. */
  connectionOptions(connectionId: string, field: string, repository?: string): Promise<ConnectionChoice[]> {
    return api!.connectionOptions(connectionId, field, repository);
  },
  /** A project's Kubernetes clusters, each with its environment's name. */
  async listClusters(project: string): Promise<LiveCluster[]> {
    return (await api!.listKubernetesClusters(id("project", project))).map((k) => ({
      ...k,
      env: envName(project, k.environment_id) ?? "",
    }));
  },
  /**
   * Adds a cluster that pulls an environment. Its token is made here and returned once: the API gets a hash to find
   * the cluster by and the public half of its key, and nothing keeps the token.
   */
  async addCluster(
    project: string,
    env: string,
    name: string,
  ): Promise<{ cluster: LiveCluster; token: string; url: string }> {
    const { newShareLink } = await loadSealer();
    const { key, publicKey, lookup } = await newShareLink();
    const cluster = await api!.createKubernetesCluster({
      project_id: id("project", project),
      environment_id: id("env", `${project}/${env}`),
      name,
      lookup,
      public_key: publicKey,
    });
    return {
      cluster: { ...cluster, env },
      token: `lskc_${key}`,
      url: agentAddresses().controlPlane,
    };
  },
  removeCluster(clusterId: string): Promise<void> {
    return api!.removeKubernetesCluster(clusterId);
  },
  serviceAccounts(): Promise<ServiceAccount[]> {
    return api!.listServiceAccounts();
  },
  createServiceAccount(name: string): Promise<ServiceAccount> {
    return api!.createServiceAccount(name);
  },
  renameServiceAccount(accountId: string, name: string): Promise<ServiceAccount> {
    return api!.renameServiceAccount(accountId, name);
  },
  pauseServiceAccount(accountId: string, paused: boolean): Promise<ServiceAccount> {
    return api!.setServiceAccountPaused(accountId, paused);
  },
  deleteServiceAccount(accountId: string): Promise<void> {
    return api!.deleteServiceAccount(accountId);
  },
  serviceAccountTrusts(accountId: string): Promise<ServiceAccountTrust[]> {
    return api!.listServiceAccountTrusts(accountId);
  },
  /** The API wants a code entered in the last few minutes: whoever it lets in reads what the account was given. */
  addServiceAccountTrust(accountId: string, trusted: Trusted): Promise<ServiceAccountTrust> {
    return withFreshCode(() => api!.createServiceAccountTrust(accountId, trusted));
  },
  removeServiceAccountTrust(accountId: string, trustId: string): Promise<void> {
    return api!.deleteServiceAccountTrust(accountId, trustId);
  },
  /** What a service account may read, by the names the console shows. */
  async serviceAccountAccess(accountId: string): Promise<AccountAccess[]> {
    return (await api!.listServiceAccountGrants(accountId)).map(toAccountAccess);
  },
  /** The API wants a code entered in the last few minutes: it lets something read values. */
  async giveServiceAccountAccess(accountId: string, give: GiveAccountAccess): Promise<AccountAccess> {
    return toAccountAccess(
      await withFreshCode(() =>
        api!.giveServiceAccountGrant(accountId, {
          project_id: id("project", give.project),
          environment_id: id("env", `${give.project}/${give.env}`),
          secret_id: give.secretId,
          includes_restricted: give.includesRestricted,
          expires_at: give.expiresAt,
        }),
      ),
    );
  },
  removeServiceAccountAccess(accountId: string, accessId: string): Promise<void> {
    return api!.removeServiceAccountGrant(accountId, accessId);
  },
  /** A project's syncs, each with its environment's name. */
  async listSyncs(project: string): Promise<(Sync & { env: string })[]> {
    return (await api!.listSyncs(id("project", project))).map((y) => ({
      ...y,
      env: envName(project, y.environment_id) ?? "",
    }));
  },
  async createSync(
    project: string,
    env: string,
    body: Omit<NewSync, "project_id" | "environment_id">,
  ): Promise<Sync & { env: string }> {
    const y = await api!.createSync({
      ...body,
      project_id: id("project", project),
      environment_id: id("env", `${project}/${env}`),
    });
    return { ...y, env };
  },
  async runSync(project: string, syncId: string): Promise<Sync & { env: string }> {
    const y = await api!.runSync(syncId);
    return { ...y, env: envName(project, y.environment_id) ?? "" };
  },
  /** Turn a sync's automatic runs on or off. */
  async setAutoSync(project: string, syncId: string, on: boolean): Promise<Sync & { env: string }> {
    const y = await api!.updateSync(syncId, { auto_sync: on });
    return { ...y, env: envName(project, y.environment_id) ?? "" };
  },
  deleteSync(syncId: string, removeKeys?: boolean): Promise<void> {
    return api!.deleteSync(syncId, removeKeys);
  },
  /** Copy the keys a sync's place in the other system holds into its environment. */
  importSync(syncId: string, overwrite: boolean) {
    return api!.importSync(syncId, overwrite);
  },
};
