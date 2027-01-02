// Service accounts and the clusters they run in.
import type {
  KubernetesCluster,
  NewKubernetesCluster,
  NewServiceAccountGrant,
  ServiceAccount,
  ServiceAccountGrant,
  ServiceAccountTrust,
  Trusted,
} from "../types";
import type { Http } from "../http";

export interface ServiceAccountCalls {
  /** The Kubernetes clusters that pull one of a project's environments (those who manage the project). */
  listKubernetesClusters(projectId: string): Promise<KubernetesCluster[]>;
  /** The body carries the token's lookup hash and public key, never the token. */
  createKubernetesCluster(body: NewKubernetesCluster): Promise<KubernetesCluster>;
  removeKubernetesCluster(clusterId: string): Promise<void>;
  /** The identities of CI jobs and servers (owners and admins). */
  listServiceAccounts(): Promise<ServiceAccount[]>;
  createServiceAccount(name: string): Promise<ServiceAccount>;
  renameServiceAccount(accountId: string, name: string): Promise<ServiceAccount>;
  /** Paused, it can neither sign in nor use a token it has. */
  setServiceAccountPaused(accountId: string, paused: boolean): Promise<ServiceAccount>;
  deleteServiceAccount(accountId: string): Promise<void>;
  listServiceAccountTrusts(accountId: string): Promise<ServiceAccountTrust[]>;
  /** Lets one CI job or workload sign in as the account. */
  createServiceAccountTrust(accountId: string, trusted: Trusted): Promise<ServiceAccountTrust>;
  deleteServiceAccountTrust(accountId: string, trustId: string): Promise<void>;
  /** What the account may read, on the projects the caller manages. */
  listServiceAccountGrants(accountId: string): Promise<ServiceAccountGrant[]>;
  /** Needs a recent second step. Giving the same again renews it. */
  giveServiceAccountGrant(accountId: string, body: NewServiceAccountGrant): Promise<ServiceAccountGrant>;
  removeServiceAccountGrant(accountId: string, grantId: string): Promise<void>;
}

export const serviceAccountCalls = ({ all, c, q, run }: Http): ServiceAccountCalls => ({
  listKubernetesClusters: async (project_id) =>
    (
      await run(
        c.GET("/v1/kubernetes-clusters", {
          params: { query: { project_id } },
        }),
      )
    ).items,
  createKubernetesCluster: (body) => run(c.POST("/v1/kubernetes-clusters", { body })),
  removeKubernetesCluster: async (cluster_id) => {
    await run(
      c.DELETE("/v1/kubernetes-clusters/{cluster_id}", {
        params: { path: { cluster_id } },
      }),
    );
  },
  listServiceAccounts: () => all((cursor) => run(c.GET("/v1/service-accounts", { params: { query: q(cursor) } }))),
  createServiceAccount: (name) => run(c.POST("/v1/service-accounts", { body: { name } })),
  renameServiceAccount: (service_account_id, name) =>
    run(
      c.PATCH("/v1/service-accounts/{service_account_id}", {
        params: { path: { service_account_id } },
        body: { name },
      }),
    ),
  setServiceAccountPaused: (service_account_id, paused) => {
    const at = { params: { path: { service_account_id } } };
    return run(
      paused
        ? c.PUT("/v1/service-accounts/{service_account_id}/pause", at)
        : c.DELETE("/v1/service-accounts/{service_account_id}/pause", at),
    );
  },
  deleteServiceAccount: async (service_account_id) => {
    await run(
      c.DELETE("/v1/service-accounts/{service_account_id}", {
        params: { path: { service_account_id } },
      }),
    );
  },
  listServiceAccountTrusts: async (service_account_id) =>
    (
      await run(
        c.GET("/v1/service-accounts/{service_account_id}/trusts", {
          params: { path: { service_account_id } },
        }),
      )
    ).items,
  createServiceAccountTrust: (service_account_id, body) =>
    run(
      c.POST("/v1/service-accounts/{service_account_id}/trusts", {
        params: { path: { service_account_id } },
        body,
      }),
    ),
  deleteServiceAccountTrust: async (service_account_id, trust_id) => {
    await run(
      c.DELETE("/v1/service-accounts/{service_account_id}/trusts/{trust_id}", {
        params: { path: { service_account_id, trust_id } },
      }),
    );
  },
  listServiceAccountGrants: async (service_account_id) =>
    (
      await run(
        c.GET("/v1/service-accounts/{service_account_id}/grants", {
          params: { path: { service_account_id } },
        }),
      )
    ).items,
  giveServiceAccountGrant: (service_account_id, body) =>
    run(
      c.POST("/v1/service-accounts/{service_account_id}/grants", {
        params: { path: { service_account_id } },
        body,
      }),
    ),
  removeServiceAccountGrant: async (service_account_id, grant_id) => {
    await run(
      c.DELETE("/v1/service-accounts/{service_account_id}/grants/{grant_id}", {
        params: { path: { service_account_id, grant_id } },
      }),
    );
  },
});
