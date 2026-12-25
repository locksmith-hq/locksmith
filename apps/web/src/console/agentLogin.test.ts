import { afterEach, describe, expect, it, vi } from "vitest";
import {
  agentAddresses,
  apiAddress,
  agentLoginCommand,
  GATEWAY_PLACEHOLDER,
  mcpAddresses,
  readIssuer,
} from "./agentLogin";

describe("agent login command", () => {
  it("fills in this origin for a relative API address and the gateway's own address", () => {
    const read = (n: string) => ({ VITE_API_URL: "/", VITE_GATEWAY_URL: "http://localhost:8081/" })[n];
    const a = agentAddresses("http://localhost:8080/#/access/agents", read);
    expect(a).toEqual({ controlPlane: "http://localhost:8080", gateway: "http://localhost:8081" });
    expect(agentLoginCommand(a)).toBe(
      "smith login --agent \\\n  --control-plane-url http://localhost:8080 \\\n  --gateway-url http://localhost:8081",
    );
  });

  it("keeps the access key off the command line", () => {
    const cmd = agentLoginCommand(agentAddresses("https://console.example.com/", () => undefined));
    expect(cmd).not.toMatch(/lse_|--secret|ENROLLMENT/);
    expect(cmd).toContain(`--gateway-url ${GATEWAY_PLACEHOLDER}`);
    expect(cmd).toContain("--control-plane-url https://console.example.com");
  });
});

describe("MCP addresses", () => {
  it("are the install's own: the Hub MCP setting and the gateway's /mcp", () => {
    const read = (n: string) =>
      ({ VITE_GATEWAY_URL: "http://localhost:8081/", VITE_HUB_MCP_URL: "https://locksmith.example.com/mcp" })[n];
    expect(mcpAddresses("http://localhost:8080/", read)).toEqual({
      hub: "https://locksmith.example.com/mcp",
      agent: "http://localhost:8081/mcp",
    });
  });

  it("are left out when the install has not set them up, never a sample", () => {
    expect(mcpAddresses("http://localhost:8080/", () => undefined)).toEqual({ hub: undefined, agent: undefined });
  });
});

describe("the agent sign-in's issuer", () => {
  afterEach(() => vi.unstubAllGlobals());
  const answers = (body: unknown, ok = true) => {
    const fetched = vi.fn(async () => ({ ok, json: async () => body }));
    vi.stubGlobal("fetch", fetched);
    return fetched;
  };

  it("is what the API says, which can be the gateway's address", async () => {
    const fetched = answers({ issuer: "https://gateway.example.com/v1/oauth" });
    expect(await readIssuer("https://console.example.com")).toBe("https://gateway.example.com/v1/oauth");
    expect(fetched).toHaveBeenCalledWith("https://console.example.com/v1/oauth/.well-known/oauth-authorization-server");
  });

  it("is the API's own address when the API does not say", async () => {
    answers({}, false);
    expect(await readIssuer("https://console.example.com")).toBe("https://console.example.com/v1/oauth");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    expect(await readIssuer("https://console.example.com")).toBe("https://console.example.com/v1/oauth");
  });
});

describe("the address an API key calls", () => {
  const here = "https://console.example.com/#/account";
  it("is the public one when the install has it, else the API's own", () => {
    const read = (n: string) => ({ VITE_PUBLIC_API_URL: "https://api.example.com/" })[n];
    expect(apiAddress(here, read, true)).toBe("https://api.example.com");
    expect(apiAddress(here, () => undefined, false)).toBe("https://console.example.com");
  });
  it("is unknown where the console's address takes only the console's calls", () => {
    expect(apiAddress(here, () => undefined, true)).toBeUndefined();
  });
});
