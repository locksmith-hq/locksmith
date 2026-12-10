import { expect, test } from "vitest";
import { checkPlatform, mcpAddress } from "./AgentPlatforms";
import { GATEWAY_PLACEHOLDER } from "./agentLogin";

test("the add form wants a free name and an https issuer", () => {
  const ok = { name: "Claude agents", issuer: "https://identity.example.com/issuers/iss_1" };
  expect(checkPlatform(ok, [])).toBeNull();
  expect(checkPlatform({ ...ok, name: " " }, [])?.field).toBe("name");
  expect(checkPlatform(ok, ["Claude agents"])?.message).toBe(
    "Claude agents is taken by a platform or a machine. Pick another name",
  );
  expect(checkPlatform({ ...ok, issuer: "identity.example.com" }, [])?.field).toBe("issuer");
  expect(checkPlatform({ ...ok, issuer: "http://identity.example.com" }, [])?.message).toBe(
    "The issuer URL must start with https://",
  );
});

test("agents connect to the gateway's MCP endpoint", () => {
  expect(mcpAddress("https://gw.example.com")).toBe("https://gw.example.com/mcp");
});

test("no address to copy when the console does not know the gateway's", () => {
  expect(mcpAddress(GATEWAY_PLACEHOLDER)).toBeNull();
});
