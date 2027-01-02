// Keys that sign and encrypt.
import type {
  KmsDefaults,
  KmsDefaultsUpdate,
  KmsGrant,
  KmsGrantUpdate,
  KmsKey,
  KmsKeyUpdate,
  KmsKeyVersion,
  KmsPublicKey,
  NewKmsGrant,
  NewKmsKey,
} from "../types";
import type { Http } from "../http";

export interface KmsCalls {
  /** A project's KMS keys, by name (the project's viewers). */
  listKmsKeys(projectId: string): Promise<KmsKey[]>;
  createKmsKey(body: NewKmsKey): Promise<KmsKey>;
  getKmsKey(keyId: string): Promise<KmsKey>;
  /** Description, on/off, retiring old versions and the rotation schedule (`rotation_days` 0 turns it off). */
  updateKmsKey(keyId: string, body: KmsKeyUpdate): Promise<KmsKey>;
  /** Makes a new primary version; older ones still decrypt and verify until retired. */
  rotateKmsKey(keyId: string): Promise<KmsKey>;
  /** What a new key and a deletion start with when left out (`rotation_days` null: manual only). */
  getKmsDefaults(): Promise<KmsDefaults>;
  /** Changes the KMS defaults (owners and admins); `rotation_days` 0 makes new keys manual only. */
  setKmsDefaults(body: KmsDefaultsUpdate): Promise<KmsDefaults>;
  /** Marks the key pending deletion; it is gone for good after `waitingDays` (7 to 30, the workspace's default). */
  scheduleKmsKeyDeletion(keyId: string, waitingDays?: number): Promise<KmsKey>;
  /** Takes a pending deletion back; the key comes back disabled. */
  cancelKmsKeyDeletion(keyId: string): Promise<KmsKey>;
  listKmsKeyVersions(keyId: string): Promise<KmsKeyVersion[]>;
  /** The public key of an asymmetric key: its current version, or the one asked for. */
  getKmsPublicKey(keyId: string, version?: number): Promise<KmsPublicKey>;
  listKmsGrants(keyId: string): Promise<KmsGrant[]>;
  createKmsGrant(keyId: string, body: NewKmsGrant): Promise<KmsGrant>;
  updateKmsGrant(keyId: string, grantId: string, body: KmsGrantUpdate): Promise<KmsGrant>;
  deleteKmsGrant(keyId: string, grantId: string): Promise<void>;
}

export const kmsCalls = ({ c, run }: Http): KmsCalls => ({
  listKmsKeys: async (project_id) =>
    (
      await run(
        c.GET("/v1/projects/{project_id}/kms/keys", {
          params: { path: { project_id } },
        }),
      )
    ).items,
  createKmsKey: (body) => run(c.POST("/v1/kms/keys", { body })),
  getKmsKey: (key_id) => run(c.GET("/v1/kms/keys/{key_id}", { params: { path: { key_id } } })),
  updateKmsKey: (key_id, body) =>
    run(
      c.PATCH("/v1/kms/keys/{key_id}", {
        params: { path: { key_id } },
        body,
      }),
    ),
  rotateKmsKey: (key_id) =>
    run(
      c.POST("/v1/kms/keys/{key_id}/rotate", {
        params: { path: { key_id } },
      }),
    ),
  getKmsDefaults: () => run(c.GET("/v1/kms/defaults")),
  setKmsDefaults: (body) => run(c.PUT("/v1/kms/defaults", { body })),
  scheduleKmsKeyDeletion: (key_id, waiting_days) =>
    run(
      c.POST("/v1/kms/keys/{key_id}/deletion", {
        params: { path: { key_id } },
        body: waiting_days === undefined ? {} : { waiting_days },
      }),
    ),
  cancelKmsKeyDeletion: (key_id) =>
    run(
      c.DELETE("/v1/kms/keys/{key_id}/deletion", {
        params: { path: { key_id } },
      }),
    ),
  getKmsPublicKey: (key_id, version) =>
    run(
      c.GET("/v1/kms/keys/{key_id}/public-key", {
        params: {
          path: { key_id },
          query: version === undefined ? {} : { version },
        },
      }),
    ),
  listKmsKeyVersions: async (key_id) =>
    (
      await run(
        c.GET("/v1/kms/keys/{key_id}/versions", {
          params: { path: { key_id } },
        }),
      )
    ).items,
  listKmsGrants: async (key_id) =>
    (
      await run(
        c.GET("/v1/kms/keys/{key_id}/grants", {
          params: { path: { key_id } },
        }),
      )
    ).items,
  createKmsGrant: (key_id, body) =>
    run(
      c.POST("/v1/kms/keys/{key_id}/grants", {
        params: { path: { key_id } },
        body,
      }),
    ),
  updateKmsGrant: (key_id, grant_id, body) =>
    run(
      c.PATCH("/v1/kms/keys/{key_id}/grants/{grant_id}", {
        params: { path: { key_id, grant_id } },
        body,
      }),
    ),
  deleteKmsGrant: async (key_id, grant_id) => {
    await run(
      c.DELETE("/v1/kms/keys/{key_id}/grants/{grant_id}", {
        params: { path: { key_id, grant_id } },
      }),
    );
  },
});
