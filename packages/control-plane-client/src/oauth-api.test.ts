import { describe, expect, it, vi } from "vitest";
import { OAuthError } from "./oauth";
import { createConnectionsApi, sampleConnectionsApi } from "./oauth-api";
import { oauthConnection, oauthConnectionRefreshFailed, oauthProviders } from "./oauth-fixtures";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe("createConnectionsApi", () => {
  it("reads the list routes with the bearer token and unwraps items", async () => {
    const f = vi.fn(async () => json({ items: oauthProviders }));
    const api = createConnectionsApi("https://api.test/", "https://gw.test", () => "tok", f as typeof fetch);
    expect(await api.providers()).toEqual(oauthProviders);
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://api.test/v1/oauth/providers");
    expect((init.headers as Record<string, string>).authorization).toBe("Bearer tok");
  });

  it("turns a 403 into an OAuthError with the status", async () => {
    const f = vi.fn(async () => json({ message: "no" }, 403));
    const api = createConnectionsApi("https://api.test", "https://gw.test", undefined, f as typeof fetch);
    await expect(api.connections()).rejects.toMatchObject({ status: 403, name: "OAuthError" });
  });

  it("creates and revokes a grant on the connection-grants route", async () => {
    const f = vi.fn(async (_u: string, init?: RequestInit) =>
      init?.method === "DELETE" ? new Response(null, { status: 204 }) : json({ id: "g1" }),
    );
    const api = createConnectionsApi("https://api.test", "https://gw.test", undefined, f as unknown as typeof fetch);
    await api.createGrant({ agent_id: "a", connection_id: "c" });
    await api.revokeGrant("g 1");
    expect(f.mock.calls[0]![0]).toBe("https://api.test/v1/oauth/connection-grants");
    expect(f.mock.calls[1]![0]).toBe("https://api.test/v1/oauth/connection-grants/g%201");
  });
});

describe("sampleConnectionsApi", () => {
  it("connects, confirms and disconnects", async () => {
    const api = sampleConnectionsApi({ connections: [] });
    const { flow_id } = await api.connect({ provider: "github", return_to: "http://x" });
    const c = await api.confirm(flow_id);
    expect((await api.connections()).map((x) => x.id)).toEqual([c.id]);
    await expect(api.confirm(flow_id)).rejects.toMatchObject({ slug: "flow_not_found" });
    const gone = await api.disconnect(c.id);
    expect(gone.revoked_at_provider).toBe(true);
    expect(await api.connections()).toEqual([]);
  });

  it("refuses a grant on a connection that needs reconnecting and drops grants on disconnect", async () => {
    const api = sampleConnectionsApi({ connections: [oauthConnection, oauthConnectionRefreshFailed] });
    await expect(
      api.createGrant({ agent_id: "a", connection_id: oauthConnectionRefreshFailed.id }),
    ).rejects.toBeInstanceOf(OAuthError);
    await api.createGrant({ agent_id: "a", connection_id: oauthConnection.id });
    await api.disconnect(oauthConnection.id);
    expect(await api.grants()).toEqual([]);
  });

  it("reports an unsupported revoke", async () => {
    const api = sampleConnectionsApi();
    const { flow_id } = await api.connect({ provider: "atlassian", return_to: "http://x" });
    const c = await api.confirm(flow_id);
    expect((await api.disconnect(c.id)).revoked_at_provider).toBe(false);
  });
});
