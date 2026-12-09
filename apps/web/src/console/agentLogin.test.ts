import { describe, expect, it } from "vitest";
import { agentAddresses, agentLoginCommand, GATEWAY_PLACEHOLDER } from "./agentLogin";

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
