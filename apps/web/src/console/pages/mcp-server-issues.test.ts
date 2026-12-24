import { expect, test } from "vitest";
import { localDateTime } from "../time";
import { needsFix, serverIssues, STATUS_LABEL } from "./mcp-servers-data";

const base = {
  status: "active" as const,
  enabled: true,
  auth: "secret_header" as const,
  secret_id: "sec1",
  credential_hidden: false,
  user_input: { forms: true, links: false, link_domains: [], dynamic_skills: false },
  when_tool_changes: { description: "hold", schema: "hold", hints: "hold", exceptions: [] },
  check_problem: null,
  disconnected_at: null,
  last_used_at: null,
};

test("the console shows four statuses that say what to do", () => {
  expect(STATUS_LABEL.active[0]).toBe("Connected");
  expect(STATUS_LABEL.needs_sign_in[0]).toBe("Reconnect required");
  expect(STATUS_LABEL.failing[0]).toBe("Needs attention");
  expect(STATUS_LABEL.paused[0]).toBe("Disabled");
  expect(needsFix({ status: "needs_sign_in" })).toBe(true);
  expect(needsFix({ status: "paused" })).toBe(false);
});

test("a working server has nothing to fix", () => {
  expect(serverIssues(base)).toEqual([]);
});

test("a deleted secret asks for another, in Settings", () => {
  const [i, ...rest] = serverIssues({ ...base, status: "needs_sign_in", secret_id: null });
  expect(rest).toEqual([]);
  expect(i).toMatchObject({ id: "secret_deleted", fix: "settings", fixLabel: "Pick a secret" });
});

test("a refused sign-in asks to reconnect, and a failed check to check again", () => {
  expect(
    serverIssues({ ...base, status: "needs_sign_in", check_problem: "the server refused the credential" }),
  ).toEqual([{ id: "sign_in", text: "The server refused the credential.", fix: "settings", fixLabel: "Reconnect" }]);
  expect(serverIssues({ ...base, status: "failing" })[0]).toMatchObject({ id: "failing", fix: "check" });
});

test("more than one thing can be wrong at once", () => {
  const ids = serverIssues({ ...base, status: "paused", enabled: false, secret_id: null }).map((i) => i.id);
  expect(ids).toEqual(["disabled", "secret_deleted"]);
});

test("a credential the viewer cannot see is not reported as deleted", () => {
  expect(serverIssues({ ...base, secret_id: null, credential_hidden: true })).toEqual([]);
});

test("a disconnected server says since when, in the viewer's time zone, before what the last check found", () => {
  const [i] = serverIssues({
    ...base,
    status: "failing",
    check_problem: "the server did not answer in time",
    disconnected_at: "2026-12-14T07:05:00Z",
  });
  expect(i).toMatchObject({ id: "failing", fix: "check" });
  expect(i?.text).toMatch(/^Disconnected since .+\. The server did not answer in time\.$/);
  expect(i?.text).toContain(localDateTime("2026-12-14T07:05:00Z"));
  // One failed check is not a disconnect yet: no time.
  expect(serverIssues({ ...base, status: "failing" })[0]?.text).toBe("The last check didn't get an answer.");
});
