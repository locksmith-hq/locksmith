import { expect, it } from "vitest";
import { exportFilterOf, levelOf, logFilterOf, matchesLog, sampleLogs } from "./diagnosticsRules";

const NOW = Date.parse("2026-12-15T12:00:00Z") / 1000;

it("sends the picked levels, the window and the search as the API's filter", () => {
  expect(logFilterOf({}, "")).toEqual({});
  expect(logFilterOf({ level: ["Warning", "Critical"], when: ["Last hour"] }, "  slow query ", NOW)).toEqual({
    level: ["critical", "warn"],
    from: "2026-12-15T11:00:00.000Z",
    q: "slow query",
  });
  // A trace id typed in the search finds that trace.
  expect(logFilterOf({}, "4BF92F3577B34DA6A3CE929D0E0E4736")).toEqual({ trace_id: "4bf92f3577b34da6a3ce929d0e0e4736" });
  expect(logFilterOf({}, "x".repeat(300)).q).toHaveLength(200);
});

it("exports the page's filters over the range picked in the modal", () => {
  const page = logFilterOf({ level: ["Error"], when: ["Last 15 minutes"] }, "mail", NOW);
  expect(exportFilterOf(page, null, NOW)).toEqual({ level: ["error"], q: "mail" });
  expect(exportFilterOf(page, 86_400, NOW)).toEqual({ level: ["error"], q: "mail", from: "2026-12-14T12:00:00.000Z" });
});

it("filters sample events the way the server does", () => {
  const logs = sampleLogs(NOW * 1000);
  const bodies = (f: Parameters<typeof matchesLog>[1]) => logs.filter((e) => matchesLog(e, f)).map((e) => e.body);
  expect(bodies({ level: ["critical", "error"] })).toEqual(["secret read failed", "email not delivered"]);
  expect(bodies({ q: "SECRET.READ" })).toEqual(["secret read failed"]);
  expect(bodies({ trace_id: "4bf92f3577b34da6a3ce929d0e0e4736" })).toEqual(["request finished"]);
  expect(bodies({ from: new Date((NOW - 20 * 60) * 1000).toISOString() })).toHaveLength(3);
  // Nothing in the samples looks like a secret or a person's address.
  expect(JSON.stringify(logs)).not.toMatch(/@|password|token/i);
});

it("names levels as people read them and marks the ones that need attention", () => {
  expect(levelOf("CRITICAL")).toEqual({ label: "Critical", tone: "danger" });
  expect(levelOf("WARN")).toEqual({ label: "Warning", tone: "warning" });
  expect(levelOf("DEBUG")).toEqual({ label: "Debug" });
});
