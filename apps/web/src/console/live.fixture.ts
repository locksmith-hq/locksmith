import { vi } from "vitest";
import type { Client } from "@locksmith/control-plane-client";

// The WebAssembly sealer is exercised in packages/seal; here it is a stand-in that shows what it was given.
vi.mock("@locksmith/seal", () => ({
  newBindRef: () => "bind-1",
  sealValue: vi.fn(async (i: { value: string; secretRef: string; version: number }) => {
    if (i.value === "refuse") throw new Error("the environment key is not signed by this workspace's gateway");
    return { ciphertext: `ct:${i.secretRef}:${i.version}`, wrapped_dek: "wd" };
  }),
}));

export const at = "2026-11-01T00:00:00Z";
export const in15 = "2026-11-01T00:15:00Z";
export const sessionAt = { agent_id: "a1", agent_name: "ci", started_at: at, last_seen_at: at, conversation: null };
export const stamp = { created_at: at, updated_at: at };

/** `api` with the lists over the whole workspace, made of its lists per project, environment and agent. */
export const whole = (api: Client): Client => {
  const envs = async () =>
    (
      await Promise.all(
        (await api.listProjects()).map(async (p) =>
          (await api.listEnvironments(p.id)).map((e) => ({ ...e, project_id: p.id })),
        ),
      )
    ).flat();
  // The same object, so a test that changes a method later changes it for the console too.
  return Object.assign(api, {
    listAllEnvironments: envs,
    listAllSecrets: async () =>
      (
        await Promise.all(
          (await envs()).map(async (e) =>
            (await api.listSecrets(e.project_id, e.id)).map((s) => ({ ...s, environment_id: e.id })),
          ),
        )
      ).flat(),
    listAllGrants: async () => (await Promise.all((await api.listAgents()).map((a) => api.listGrants(a.id)))).flat(),
  });
};
