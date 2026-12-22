import { expect, test } from "vitest";
import { bare, story, TOOLS } from "./policy";

const slack = TOOLS[2];

test("a tool in the policy goes out, one outside it is refused", () => {
  const open = story(slack, true);
  expect(open.steps[2].name).toBe("The call goes out");
  expect(open.call).toContain("slack.com");
  expect(open.answer).toContain("200 OK");

  const shut = story(slack, false);
  expect(shut.steps[1].text).toContain("is not in");
  expect(shut.steps[2].name).toBe("The call is refused");
  expect(shut.answer).toContain("refused");
  // The call the agent makes is the same either way: only the answer changes.
  expect(shut.call).toBe(open.call);
});

test("without Smith MCP the agent uses its own key, and nothing checks the call", () => {
  const raw = bare(slack);
  expect(raw.steps.map((x) => x.name)).toEqual([
    "The agent holds the key",
    "Nothing checks the call",
    "The key can leak",
  ]);
  expect(raw.steps[1].text).toContain(slack.host);
  expect(raw.call).toContain(slack.grant);
  expect(raw.answer).toContain("the agent used the key itself");
});

test("six tools, as the copy says (the other five, 6 keys in its config)", () => {
  expect(TOOLS).toHaveLength(6);
});
