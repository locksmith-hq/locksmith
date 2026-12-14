import { describe, expect, it } from "vitest";
import { agentAddresses, agentLoginCommand, GATEWAY_PLACEHOLDER, mcpAddresses } from "./agentLogin";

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
