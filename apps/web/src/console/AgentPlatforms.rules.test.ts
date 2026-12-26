import { expect, test } from "vitest";
import { checkPlatform, mcpAddress, platformLogo, sharedIssuer, signInValues } from "./AgentPlatforms";
import { GATEWAY_PLACEHOLDER } from "./agentLogin";

test("the add form wants a free name and an https issuer", () => {
  const ok = { name: "Claude agents", issuer: "https://identity.example.com/issuers/iss_1" };
  expect(checkPlatform(ok, [])).toBeNull();
  expect(checkPlatform({ ...ok, name: " " }, [])?.field).toBe("name");
  expect(checkPlatform(ok, ["Claude agents"])?.message).toBe(
    "Claude agents is taken by a platform or a machine identity. Pick another name",
  );
  expect(checkPlatform({ ...ok, issuer: "identity.example.com" }, [])?.field).toBe("issuer");
  expect(checkPlatform({ ...ok, issuer: "http://identity.example.com" }, [])?.message).toBe(
    "The issuer URL must start with https://",
  );
});

test("an issuer that all of a platform's customers share needs the organization", () => {
  const tag = { name: "Claude Tag", issuer: "https://identity.anthropic.com/agents" };
  for (const organization of [undefined, "", "  ", "org_*", "two words"])
    expect(checkPlatform({ ...tag, organization }, [])?.field).toBe("organization");
  expect(checkPlatform({ ...tag, organization: " org_01Hx-a " }, [])).toBeNull();
  expect(sharedIssuer("https://identity.anthropic.com/issuers/")).toBe(true);
  expect(sharedIssuer("https://identity.anthropic.com/issuers/iss_1")).toBe(false);
  expect(sharedIssuer("https://identity.example.com/agents")).toBe(false);
  expect(sharedIssuer("not a url")).toBe(false);
});

test("the token endpoint is next to the workspace's own issuer URL", () => {
  expect(signInValues("https://gw.example.com/v1/oauth/org_1")).toEqual({
    tokenEndpoint: "https://gw.example.com/v1/oauth/token",
    issuer: "https://gw.example.com/v1/oauth/org_1",
  });
});

test("agents connect to the gateway's MCP endpoint", () => {
  expect(mcpAddress("https://gw.example.com")).toBe("https://gw.example.com/mcp");
});

test("no address to copy when the console does not know the gateway's", () => {
  expect(mcpAddress(GATEWAY_PLACEHOLDER)).toBeNull();
});

test("a platform's logo comes from its issuer's domain", () => {
  expect(platformLogo("https://identity.anthropic.com/issuers/iss_1")).toBe("claude");
  expect(platformLogo("https://auth.openai.com/x")).toBe("openai");
  expect(platformLogo("https://notanthropic.com/x")).toBeNull();
  expect(platformLogo("not a url")).toBeNull();
  // Plain Google OIDC and GKE issuers are not an agent platform's mark.
  expect(platformLogo("https://accounts.google.com")).toBeNull();
  expect(platformLogo("https://container.googleapis.com/v1/projects/p")).toBeNull();
});
