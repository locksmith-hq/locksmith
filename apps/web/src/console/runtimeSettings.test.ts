import { describe, expect, it } from "vitest";
import { loadSettings, setting } from "./runtimeSettings";

const json = (body: unknown, status = 200) =>
  (async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;

describe("console settings", () => {
  it("reads nothing from the server unless the build asks for it", async () => {
    let called = false;
    await loadSettings(
      (async () => {
        called = true;
        return new Response("{}");
      }) as unknown as typeof fetch,
      {},
    );
    expect(called).toBe(false);
  });

  it("takes the server's values where the build has none, and the build's where it has one", async () => {
    await loadSettings(
      json({ apiUrl: "/", oidcIssuer: "http://localhost:8180/realms/locksmith", sealVerifyingKey: "AQID", extra: "x" }),
      { VITE_RUNTIME_CONFIG: "1" },
    );
    expect(setting("VITE_API_URL", {})).toBe("/");
    expect(setting("VITE_OIDC_ISSUER", {})).toBe("http://localhost:8180/realms/locksmith");
    expect(setting("VITE_SEAL_VERIFYING_KEY", { VITE_SEAL_VERIFYING_KEY: "pinned" })).toBe("pinned");
    expect(setting("VITE_SEAL_VERIFYING_KEY", { VITE_SEAL_VERIFYING_KEY: "" })).toBe("AQID");
    expect(setting("VITE_OIDC_CLIENT_ID", {})).toBeUndefined();
  });

  it("fails instead of opening without the install's settings", async () => {
    await expect(loadSettings(json({}, 404), { VITE_RUNTIME_CONFIG: "1" })).rejects.toThrow("/config.json");
    await expect(
      loadSettings((async () => new Response("not json")) as unknown as typeof fetch, { VITE_RUNTIME_CONFIG: "1" }),
    ).rejects.toThrow("/config.json");
  });
});
