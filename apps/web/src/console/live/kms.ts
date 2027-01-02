// Keys that sign and encrypt.
import type {
  KmsDefaults,
  KmsGrant,
  KmsKey,
  KmsKeyUpdate,
  KmsKeyVersion,
  KmsPublicKey,
} from "@locksmith/control-plane-client";
import { agentNameOf, api, id, ids } from "./ids";
import { opensByGrantOnly } from "../permissions";

export const kmsChanges = {
  /**
   * KMS keys, each with its project's name: of one project, or of every project the console knows. A project the
   * viewer may not read (403) is left out; when every project refuses, the refusal is the answer.
   */
  async listKmsKeys(project?: string): Promise<(KmsKey & { project: string })[]> {
    const names = (project ? [project] : [...ids.project.keys()]).filter((name) => !opensByGrantOnly(name));
    const lists = await Promise.allSettled(
      names.map(async (name) =>
        (await api!.listKmsKeys(id("project", name))).map((k) => ({
          ...k,
          project: name,
        })),
      ),
    );
    const refused = lists.find(
      (r): r is PromiseRejectedResult => r.status === "rejected" && (r.reason as { status?: number })?.status !== 403,
    );
    if (refused) throw refused.reason;
    const read = lists.filter((r) => r.status === "fulfilled");
    if (names.length > 0 && read.length === 0) throw (lists[0] as PromiseRejectedResult).reason;
    return read.flatMap((r) => r.value).sort((a, b) => a.name.localeCompare(b.name));
  },
  async createKmsKey(
    project: string,
    body: {
      name: string;
      description?: string;
      spec: string;
      rotation_days?: number | null;
    },
  ): Promise<KmsKey & { project: string }> {
    return {
      ...(await api!.createKmsKey({
        ...body,
        project_id: id("project", project),
      })),
      project,
    };
  },
  getKmsKey(keyId: string): Promise<KmsKey> {
    return api!.getKmsKey(keyId);
  },
  updateKmsKey(keyId: string, body: KmsKeyUpdate): Promise<KmsKey> {
    return api!.updateKmsKey(keyId, body);
  },
  rotateKmsKey(keyId: string): Promise<KmsKey> {
    return api!.rotateKmsKey(keyId);
  },
  /** What a new key and a deletion start with (`rotation_days` null: manual only). */
  kmsDefaults(): Promise<KmsDefaults> {
    return api!.getKmsDefaults();
  },
  /** Owners and admins: `rotation_days` 0 makes new keys manual only. */
  setKmsDefaults(body: { rotation_days?: number; deletion_days?: number }): Promise<KmsDefaults> {
    return api!.setKmsDefaults(body);
  },
  scheduleKmsKeyDeletion(keyId: string, waitingDays?: number): Promise<KmsKey> {
    return api!.scheduleKmsKeyDeletion(keyId, waitingDays);
  },
  cancelKmsKeyDeletion(keyId: string): Promise<KmsKey> {
    return api!.cancelKmsKeyDeletion(keyId);
  },
  /** The public half of a signing key's version (the current one when left out), standard base64. */
  kmsPublicKey(keyId: string, version?: number): Promise<KmsPublicKey> {
    return api!.getKmsPublicKey(keyId, version);
  },
  listKmsKeyVersions(keyId: string): Promise<KmsKeyVersion[]> {
    return api!.listKmsKeyVersions(keyId);
  },
  /** A key's grants, each with its agent's name as the console knows it. */
  async listKmsGrants(keyId: string): Promise<(KmsGrant & { agent: string })[]> {
    return (await api!.listKmsGrants(keyId)).map((g) => ({
      ...g,
      agent: agentNameOf(g.agent_id),
    }));
  },
  async giveKmsGrant(keyId: string, agent: string, operations: string[]): Promise<KmsGrant & { agent: string }> {
    return {
      ...(await api!.createKmsGrant(keyId, {
        agent_id: id("agent", agent),
        operations,
      })),
      agent,
    };
  },
  async changeKmsGrant(keyId: string, grantId: string, operations: string[]): Promise<KmsGrant & { agent: string }> {
    const g = await api!.updateKmsGrant(keyId, grantId, { operations });
    return { ...g, agent: agentNameOf(g.agent_id) };
  },
  removeKmsGrant(keyId: string, grantId: string): Promise<void> {
    return api!.deleteKmsGrant(keyId, grantId);
  },
  /** One page of the ledger's KMS events (keys, grants and every use), newest first, and where the next page starts. */
  async kmsEvents(cursor: string | null, kind: string[] = ["kms.*"]) {
    const page = await api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: { kind },
    });
    return { events: page.items, next: page.next ?? null };
  },
  /** What the plan allows of the KMS and what the workspace uses this month. Null limits are unlimited. */
  async kmsUsage() {
    const e = await api!.entitlements();
    return {
      keys: e.usage.kms_keys,
      keysLimit: e.limits.kms_keys,
      operations: e.usage.kms_operations_this_month,
      operationsLimit: e.limits.kms_operations_per_month,
    };
  },
};
