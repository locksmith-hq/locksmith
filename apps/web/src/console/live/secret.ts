// Changes to secrets, their bindings, versions and share links.
import type { Binding } from "../pages/bindings-data";
import { api, bindingRows, id, ids, secs } from "./ids";
import type {
  AwsRoleSetup,
  DatabaseAccount,
  GatewayBindingUpdate,
  GcpAccessSetup,
  NewGatewayBinding,
} from "@locksmith/control-plane-client";
import { loadSealer, pinnedSealKey, sealKey, writeSealed } from "./seal";
import * as seed from "../data";
import { waitsForApproval } from "./refusals";
import { linkFor, shareBody, toShare, type ShareInput } from "./shares";
import { currentOrgRef } from "./orgs";

export const secretChanges = {
  /** A new gateway binding (owners and admins); returns it as stored. */
  async bindings(): Promise<Binding[]> {
    return bindingRows(await api!.listGatewayBindings());
  },
  async createBinding(body: NewGatewayBinding) {
    return api!.createGatewayBinding(body);
  },
  /** Has the gateway sign in to a saved database once and say what its user can do. */
  testDatabase(bindingId: string): Promise<DatabaseAccount> {
    return api!.testGatewayBinding(bindingId);
  },
  async replaceBinding(id: string, body: GatewayBindingUpdate) {
    return api!.replaceGatewayBinding(id, body);
  },
  async deleteBinding(id: string) {
    await api!.deleteGatewayBinding(id);
  },
  /**
   * A new secret with its first version. The value is sealed in this browser to the environment's key, after that
   * key's signature checks out against the pinned signer, so the API only ever receives ciphertext. The secret's id
   * is part of what is sealed, so its metadata is created first; if sealing or the write then fails, it is deleted
   * again so no empty secret is left behind. Where changes need approval the write is refused but kept, and the secret
   * stays in the list without a value. Returns the new secret's id.
   */
  async addSecret(project: string, env: string, name: string, value: string) {
    const pid = id("project", project);
    const eid = id("env", `${project}/${env}`);
    pinnedSealKey();
    // The secret's metadata, the seal key and the sealer load at the same time; the sealed write needs all three.
    void loadSealer().catch(() => undefined);
    void sealKey(pid, eid).catch(() => undefined);
    const s = await api!.createSecret(pid, eid, { name });
    // The ledger names secrets from this list (refName), so a new one joins it at once, not at the next sign-in.
    const list = (version: number) =>
      seed.secrets.unshift({
        id: s.id,
        project,
        env,
        name,
        version,
        updated: Math.floor(Date.now() / 1000),
        lastUsed: null,
        grants: [],
      });
    try {
      await writeSealed(pid, eid, s.id, s.seal_ref, 1, value);
    } catch (e) {
      // The value was kept and waits for approval: the name stays, with no value until it is approved.
      if (waitsForApproval(e)) {
        list(0);
        throw e;
      }
      // Remove the empty secret again. If that fails too, say so: the person must delete it before trying the name again.
      const left = await api!.deleteSecret(pid, eid, s.id).then(
        () => false,
        () => true,
      );
      if (left)
        throw new Error(
          `${e instanceof Error ? e.message : "Saving the value failed."} The empty secret ${name} could not be removed: delete it, then add it again.`,
          { cause: e },
        );
      throw e;
    }
    list(1);
    return s.id;
  },
  /**
   * An SSH server agents log in to: its private key as a secret, sealed in this browser, and the binding that says which
   * server and user it is for. Without the binding the key would be of no use, so it is deleted again if that fails.
   * `waits`: changes need approval here, so the key has no value until someone approves it.
   */
  async addWithBinding(project: string, env: string, name: string, file: string, binding: NewGatewayBinding) {
    let waits = false;
    let secretId: string | undefined;
    try {
      secretId = await secretChanges.addSecret(project, env, name, file);
    } catch (e) {
      secretId = seed.secrets.find((s) => s.project === project && s.env === env && s.name === name)?.id;
      if (!waitsForApproval(e) || !secretId) throw e;
      waits = true;
    }
    try {
      const spec = { ...binding.spec, secret_id: secretId };
      return {
        id: secretId,
        waits,
        binding: await api!.createGatewayBinding({ ...binding, spec }),
      };
    } catch (e) {
      const left = await api!.deleteSecret(id("project", project), id("env", `${project}/${env}`), secretId).then(
        () => false,
        () => true,
      );
      // The key is still stored: it stays in the list, and the user must delete it before trying the name again.
      if (left)
        throw new Error(
          `${e instanceof Error ? e.message : "Saving the server failed."} The secret ${name} with its key could not be removed: delete it, then add the server again.`,
          { cause: e },
        );
      seed.secrets.splice(0, seed.secrets.length, ...seed.secrets.filter((s) => s.id !== secretId));
      throw e;
    }
  },
  /** A cloud role: a secret with no value. Returns its id, which is also the external ID its role requires. */
  async addCloudRole(project: string, env: string, name: string) {
    const s = await api!.createSecret(id("project", project), id("env", `${project}/${env}`), {
      name,
      cloud_role: true,
    });
    seed.secrets.unshift({
      id: s.id,
      project,
      env,
      name,
      version: 0,
      updated: Math.floor(Date.now() / 1000),
      lastUsed: null,
      cloudRole: true,
      grants: [],
    });
    return s.id;
  },
  /** What the AWS role behind a cloud role must trust. */
  secretAwsRole(project: string, env: string, secretId: string): Promise<AwsRoleSetup> {
    return api!.getSecretAwsRole(id("project", project), id("env", `${project}/${env}`), secretId);
  },
  /** Has the gateway sign in to the AWS role once, for a cloud role. Returns the account it reached. */
  async testAwsRole(project: string, env: string, secretId: string, roleArn: string, region: string) {
    const role = { role_arn: roleArn, region };
    const at = [id("project", project), id("env", `${project}/${env}`), secretId] as const;
    return (await api!.testSecretAwsRole(...at, role)).account_id;
  },
  /** What a Google Cloud project must trust to let agents in with a cloud role. */
  secretGcpAccess(project: string, env: string, secretId: string): Promise<GcpAccessSetup> {
    return api!.getSecretGcpAccess(id("project", project), id("env", `${project}/${env}`), secretId);
  },
  /** Has the gateway sign in to Google Cloud once, for a cloud role. Returns the number of the project it reached. */
  async testGcpAccess(project: string, env: string, secretId: string, provider: string, account: string) {
    const access = {
      provider,
      ...(account ? { service_account: account } : {}),
    };
    const at = [id("project", project), id("env", `${project}/${env}`), secretId] as const;
    return (await api!.testSecretGcpAccess(...at, access)).project_number;
  },
  /** The next version of a secret, sealed in this browser the same way. Returns its number. */
  async newVersion(project: string, env: string, secretId: string, current: number, value: string) {
    const pid = id("project", project);
    const eid = id("env", `${project}/${env}`);
    const { seal_ref } = await api!.getSecret(pid, eid, secretId);
    return writeSealed(pid, eid, secretId, seal_ref, current + 1, value);
  },
  /** Brings back an older version's value as a new version. Returns the new version's number. */
  async restoreVersion(project: string, env: string, secretId: string, version: number) {
    const v = await api!.restoreSecretVersion(
      id("project", project),
      id("env", `${project}/${env}`),
      secretId,
      version,
    );
    return v.version;
  },
  /** A secret's versions, newest first, with when each was written. Never a value. */
  async versions(project: string, env: string, secretId: string): Promise<{ version: number; at: number }[]> {
    const list = await api!.listSecretVersions(id("project", project), id("env", `${project}/${env}`), secretId);
    return list.map((v) => ({ version: v.version, at: secs(v.created_at) })).reverse();
  },
  /**
   * Share links: every one for owners and admins, a project's for its admins, the viewer's own for anyone else; with
   * `project`, only that project's. Never a link or a value.
   */
  async listShares(project?: string): Promise<seed.Share[]> {
    return (await api!.listShares(project ? id("project", project) : undefined)).map(toShare);
  },
  /**
   * A share link for a pasted value: a fresh link key is made here, the value is sealed to it in this browser, and the
   * API gets the sealed value, the key's public half and a lookup hash. Returns the link, which holds the key after
   * `#` and is shown once: nothing keeps it.
   */
  async shareValue(
    input: ShareInput & { value: string; project?: string },
  ): Promise<{ share: seed.Share; link: string }> {
    const { newShareLink, newBindRef, sealShare } = await loadSealer();
    const link = await newShareLink();
    const bind = newBindRef();
    const pasted = {
      bind_ref: bind,
      ...(await sealShare({
        value: input.value,
        link,
        orgRef: currentOrgRef,
        bindRef: bind,
      })),
      // Made on a project's page: listed there.
      ...(input.project ? { project_id: id("project", input.project) } : {}),
    };
    const share = await api!.createShare({ ...shareBody(input, link), pasted });
    return { share: toShare(share), link: linkFor(link.key) };
  },
  /**
   * A share link for a saved secret's current version. The value never comes to this browser: the gateway seals the
   * version's data key to the link key made here. A production secret needs `confirmProduction`.
   */
  async shareSecret(
    input: ShareInput & {
      secretId: string;
      project: string;
      env: string;
      confirmProduction: boolean;
    },
  ): Promise<{ share: seed.Share; link: string }> {
    const { newShareLink } = await loadSealer();
    const link = await newShareLink();
    const share = await api!.createShare({
      ...shareBody(input, link),
      secret: {
        project_id: id("project", input.project),
        environment_id: id("env", `${input.project}/${input.env}`),
        secret_id: input.secretId,
        confirm_production: input.confirmProduction,
      },
    });
    return { share: toShare(share), link: linkFor(link.key) };
  },
  async revokeShare(shareId: string) {
    await api!.revokeShare(shareId);
  },
  /** What would stop working, or go with it, if the secret were deleted. */
  async secretUsages(project: string, env: string, secretId: string) {
    return api!.listSecretUsages(id("project", project), id("env", `${project}/${env}`), secretId);
  },
  /** The control plane keeps a deleted secret until the retention purge; no read returns it again. */
  async deleteSecret(project: string, env: string, secretId: string) {
    await api!.deleteSecret(id("project", project), id("env", `${project}/${env}`), secretId);
    for (const k of ids.grant.keys()) if (k.startsWith(`${secretId}|`)) ids.grant.delete(k);
  },
};
