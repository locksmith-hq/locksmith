import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { AgentLimits, ruleLine, toRow, toRule } from "./AgentLimits";

const row = { effect: "allow" as const, methods: "", hosts: "", paths: "", max: "", per: "minute" as const };

test("a row saves as a rule, and says what is wrong with a bad one", () => {
  expect(toRule({ ...row, methods: "get, post", hosts: "API.github.com", paths: "/repos/*", max: "60" })).toEqual({
    effect: "allow",
    methods: ["GET", "POST"],
    hosts: ["api.github.com"],
    paths: ["/repos/*"],
    rate: { max: 60, per: "minute" },
  });
  expect(toRule({ ...row, effect: "deny", max: "60" })).toEqual({ effect: "deny", methods: [], hosts: [], paths: [] });
  expect(toRule({ ...row, methods: "FETCH" })).toMatch(/A method is one of/);
  expect(toRule({ ...row, hosts: "https://api.github.com" })).toMatch(/A host/);
  expect(toRule({ ...row, paths: "repos" })).toMatch(/starts with \//);
  expect(toRule({ ...row, max: "0" })).toMatch(/whole number/);
  const rule = { effect: "approve" as const, methods: ["DELETE"], hosts: ["api.github.com"], paths: [] };
  expect(toRule(toRow(rule))).toEqual(rule);
});

test("a rule reads as one line", () => {
  expect(
    ruleLine({ effect: "allow", methods: ["GET"], hosts: ["api.github.com"], rate: { max: 60, per: "minute" } }),
  ).toBe("Allow: GET calls to api.github.com on any path, at most 60 a minute");
  expect(ruleLine({ effect: "deny" })).toBe("Deny: Any call to any host on any path");
});

test("an agent with no limits gets its first rule from the modal, and can lose them all", async () => {
  const onSave = vi.fn(async () => {});
  const { rerender } = render(<AgentLimits agent="ci-bot" limits={null} onSave={onSave} />);
  expect(screen.getByText(/None: it can make any call/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Limit what this agent can do" }));
  fireEvent.change(screen.getByLabelText("Methods"), { target: { value: "GET" } });
  fireEvent.change(screen.getByLabelText("Hosts"), { target: { value: "api.github.com" } });
  fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
  await waitFor(() =>
    expect(onSave).toHaveBeenCalledWith({
      v: 1,
      rules: [{ effect: "allow", methods: ["GET"], hosts: ["api.github.com"], paths: [] }],
    }),
  );
  rerender(
    <AgentLimits
      agent="ci-bot"
      limits={{ v: 1, rules: [{ effect: "allow", methods: ["GET"], hosts: ["api.github.com"] }] }}
      onSave={onSave}
    />,
  );
  expect(screen.getByText("Allow: GET calls to api.github.com on any path")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Change limits" }));
  fireEvent.click(screen.getByRole("button", { name: "Remove all limits" }));
  await waitFor(() => expect(onSave).toHaveBeenLastCalledWith(null));
});
