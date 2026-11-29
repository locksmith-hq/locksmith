import { afterEach, describe, expect, it, vi } from "vitest";
import { consoleConnectionsApi, setAccessTokenSource } from "./connections-api";

afterEach(() => setAccessTokenSource(undefined));

describe("consoleConnectionsApi", () => {
  it("uses the sample api until there is a session or an api base", async () => {
    const fetchFn = vi.fn();
    vi.stubGlobal("fetch", fetchFn);
    const api = consoleConnectionsApi({});
    expect((await api.providers()).length).toBeGreaterThan(0);
    expect(fetchFn).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("calls same-origin /v1 with the bearer from the token seam once signed in", async () => {
    const fetchFn = vi.fn(async () => new Response(JSON.stringify({ items: [] }), { status: 200 }));
    vi.stubGlobal("fetch", fetchFn);
    setAccessTokenSource(() => "tok-123");
    await consoleConnectionsApi({}).providers();
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/v1/oauth/providers");
    expect((init.headers as Record<string, string>).authorization).toBe("Bearer tok-123");
    vi.unstubAllGlobals();
  });

  it("honours the build-time api base override", async () => {
    const fetchFn = vi.fn(async () => new Response(JSON.stringify({ items: [] }), { status: 200 }));
    vi.stubGlobal("fetch", fetchFn);
    await consoleConnectionsApi({ VITE_API_BASE_URL: "https://api.acme.test/" }).connections();
    expect((fetchFn.mock.calls[0] as unknown as [string])[0]).toBe("https://api.acme.test/v1/oauth/connections");
    vi.unstubAllGlobals();
  });
});
