import assert from "node:assert/strict";
import { test } from "node:test";
import { agentLabel, agentLogoFor } from "./identity.ts";

test("agentLogoFor: matches the product family, not the exact name", () => {
  assert.equal(agentLogoFor("Claude Code (plugin:locksmith-gateway-dev:locksmith)"), "claude");
  assert.equal(agentLogoFor(null, "claude-code"), "claude");
  assert.equal(agentLogoFor("Cursor 2"), "cursor");
  assert.equal(agentLogoFor("codex-mcp-client"), "openai");
  assert.equal(agentLogoFor("Visual Studio Code"), "copilot");
  assert.equal(agentLogoFor("Antigravity"), "antigravity");
  assert.equal(agentLogoFor("ci-deploy", undefined, ""), null);
});

test("agentLabel: moves a trailing note out of the name", () => {
  assert.deepEqual(agentLabel("Claude Code (plugin:locksmith-gateway-dev:locksmith)"), {
    name: "Claude Code",
    via: "locksmith-gateway-dev plugin",
  });
  assert.deepEqual(agentLabel("Claude Code (locksmith)"), { name: "Claude Code", via: "locksmith" });
  assert.deepEqual(agentLabel("claude-laptop"), { name: "claude-laptop", via: null });
  assert.deepEqual(agentLabel("(odd)"), { name: "(odd)", via: null });
});
