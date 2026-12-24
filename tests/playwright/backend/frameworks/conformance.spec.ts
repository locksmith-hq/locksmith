// The official MCP conformance tests (@modelcontextprotocol/conformance) against the gateway's `/mcp`, for the newest
// MCP version and the one before it. Left out are the scenarios that call sample tools, prompts and resources the suite
// expects a demo server to have.
import { execFile } from "node:child_process";
import { expect, test } from "../../fixtures/agents";
import { startFront } from "./front";

const SCENARIOS = {
  "2026-07-28": [
    "server-stateless",
    "tools-list",
    "resources-list",
    "sep-2164-resource-not-found",
    "dns-rebinding-protection",
    "caching",
    "http-header-validation",
    "input-required-result-missing-input-response",
    "input-required-result-unsupported-methods",
    "input-required-result-validate-input",
  ],
  "2025-11-25": ["server-initialize", "ping", "tools-list", "resources-list", "dns-rebinding-protection"],
};

/** Checks of something the gateway does not have: it offers no prompts. */
const NOT_OURS = ["sep-2549-prompts-list-caching-hints"];

type Check = { id: string; status: string; errorMessage?: string; details?: { untestable?: boolean } };

/** Runs one scenario; an exit code says only that some check failed, so the checks are read. */
const checks = (url: string, version: string, scenario: string) =>
  new Promise<Check[]>((ok, no) => {
    const args = ["--url", url, "--scenario", scenario, "--spec-version", version, "--verbose"];
    execFile("npx", ["--yes", "@modelcontextprotocol/conformance@latest", "server", ...args], (_, out, err) => {
      const found = /^\[$[\s\S]*?^\]$/m.exec(out)?.[0];
      if (found) ok(JSON.parse(found));
      else no(new Error(`${scenario} gave no result:\n${(out + err).slice(-2000)}`));
    });
  });

for (const [version, scenarios] of Object.entries(SCENARIOS))
  test(`the gateway keeps to MCP ${version}`, async ({ bound }) => {
    const front = await startFront();
    // The suite cannot sign in, so its requests carry the token of an agent that has.
    front.signedInAs(bound.agent.token);
    try {
      // The first one alone: it fetches the package the others then share.
      const results = [await checks(front.url, version, scenarios[0]!)];
      results.push(...(await Promise.all(scenarios.slice(1).map((s) => checks(front.url, version, s)))));
      results.forEach((r, i) =>
        expect(
          r.some((c) => c.status === "SUCCESS"),
          `${scenarios[i]} checked something`,
        ).toBe(true),
      );
      // "Untestable" is the suite's word for a check that needs one of its sample tools.
      const failed = results
        .flat()
        .filter((c) => c.status === "FAILURE" && !c.details?.untestable && !NOT_OURS.includes(c.id));
      expect(failed.map((c) => `${c.id}: ${c.errorMessage}`)).toEqual([]);
    } finally {
      await front.close();
    }
  });
