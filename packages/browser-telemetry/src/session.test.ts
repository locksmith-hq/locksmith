import { describe, expect, it, vi } from "vitest";
import { apiTargets, matchesTargets, sessionBaggageFetch, sessionId, withSessionMember } from "./session";

const HERE = "https://console.example/#/home";
const ID = "3b241101-e2bb-4255-8caf-4136c566a962";

function memoryStorage() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
}

describe("sessionId", () => {
  it("makes one random UUID per tab and keeps it", () => {
    const s = memoryStorage();
    const first = sessionId(s);
    expect(first).toMatch(/^[0-9a-f-]{36}$/);
    expect(sessionId(s)).toBe(first);
    expect(sessionId(memoryStorage())).not.toBe(first);
  });

  it("makes an id on a plain http address, where the browser has no randomUUID", () => {
    vi.spyOn(crypto, "randomUUID").mockImplementation(() => {
      throw new TypeError("crypto.randomUUID is not a function");
    });
    expect(sessionId(memoryStorage())).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    vi.restoreAllMocks();
  });

  it("replaces a stored value that is not a UUID, and works without storage", () => {
    const s = memoryStorage();
    s.setItem("ls.session_id", "Bearer something");
    expect(sessionId(s, () => ID)).toBe(ID);
    const refusing = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("denied");
      },
    };
    expect(sessionId(refusing, () => ID)).toBe(ID);
  });
});

describe("apiTargets", () => {
  it("matches this origin's /v1 calls only, when the API is on this origin", () => {
    const t = apiTargets("/");
    expect(matchesTargets("/v1/orgs", t, HERE)).toBe(true);
    expect(matchesTargets("https://console.example/v1/orgs", t, HERE)).toBe(true);
    expect(matchesTargets("/config.json", t, HERE)).toBe(false);
    expect(matchesTargets("https://issuer.example/v1/token", t, HERE)).toBe(false);
  });

  it("matches a configured API origin, anchored", () => {
    const t = apiTargets("https://api.example/");
    expect(matchesTargets("https://api.example/v1/orgs", t, HERE)).toBe(true);
    expect(matchesTargets("https://api.example", t, HERE)).toBe(true);
    expect(matchesTargets("https://api.example.evil.test/v1", t, HERE)).toBe(false);
    expect(matchesTargets("https://evil.test/?u=https://api.example/v1", t, HERE)).toBe(false);
    expect(matchesTargets("https://other.example/v1/orgs", t, HERE)).toBe(false);
  });
});

describe("withSessionMember", () => {
  it("adds the id next to Sentry's members and replaces an old one", () => {
    expect(withSessionMember(null, ID)).toBe(`ls.session_id=${ID}`);
    expect(withSessionMember("sentry-trace_id=abc,ls.session_id=old", ID)).toBe(
      `sentry-trace_id=abc,ls.session_id=${ID}`,
    );
  });
});

describe("sessionBaggageFetch", () => {
  it("sends baggage to our API and nothing to anyone else", async () => {
    vi.stubGlobal("location", new URL(HERE));
    const inner = vi.fn(async () => new Response("{}"));
    const f = sessionBaggageFetch(inner, apiTargets("/"), ID);
    await f("/v1/orgs", { headers: { authorization: "x" } });
    await f("https://issuer.example/token", { method: "POST" });
    const first = new Headers((inner.mock.calls[0] as unknown as [string, RequestInit])[1].headers);
    expect(first.get("baggage")).toBe(`ls.session_id=${ID}`);
    expect(first.get("authorization")).toBe("x");
    const second = (inner.mock.calls[1] as unknown as [string, RequestInit])[1];
    expect(new Headers(second.headers).has("baggage")).toBe(false);
    vi.unstubAllGlobals();
  });
});
