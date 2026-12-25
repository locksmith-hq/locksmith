import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { Limits } from "@locksmith/control-plane-client";
import { AgentLimits, PRESETS, accessOf, presetOf, ruleLine, toRow, toRule } from "./AgentLimits";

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
  fireEvent.click(screen.getByRole("radio", { name: /^Custom rules/ }));
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  fireEvent.click(screen.getByRole("button", { name: "Add a rule" }));
  fireEvent.change(screen.getByLabelText("Methods"), { target: { value: "GET" } });
  fireEvent.change(screen.getByLabelText("Hosts"), { target: { value: "api.github.com" } });
  fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
  await waitFor(() =>
    expect(onSave).toHaveBeenCalledWith({
      v: 2,
      rules: [{ effect: "allow", methods: ["GET"], hosts: ["api.github.com"], paths: [] }],
      git: "allow",
      databases: "allow",
      cloud: "allow",
      mcp: "rules",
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
  fireEvent.click(screen.getByRole("radio", { name: /^Everything/ }));
  fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
  await waitFor(() => expect(onSave).toHaveBeenLastCalledWith(null));
});

test("limits with rules from before each kind had a choice refuse them all, and say so", () => {
  const old = { v: 1, rules: [{ effect: "allow" as const, methods: ["GET"] }] };
  expect(accessOf(old)).toEqual({ git: "deny", databases: "deny", cloud: "deny", mcp: "deny" });
  expect(accessOf({ v: 1, rules: [] }).git).toBe("allow");
  render(<AgentLimits agent="ci-bot" limits={old} onSave={vi.fn()} />);
  expect(screen.getByText("Git: Deny, cloning included")).toBeTruthy();
  expect(screen.getByText("Databases and servers: Deny")).toBeTruthy();
});

test("Git, databases and cloud credentials are limited with no rule for HTTP calls", async () => {
  const onSave = vi.fn(async () => {});
  render(<AgentLimits agent="ci-bot" limits={null} onSave={onSave} />);
  fireEvent.click(screen.getByRole("button", { name: "Limit what this agent can do" }));
  fireEvent.click(screen.getByRole("radio", { name: /^Custom rules/ }));
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  for (const [kind, choice] of [
    ["Git", "Ask before deletes and force pushes"],
    ["Databases and servers", "Ask before it connects"],
    ["Cloud credentials", "Ask before they are issued"],
  ]) {
    fireEvent.keyDown(screen.getByLabelText(kind!), { key: "Enter" });
    fireEvent.click(await screen.findByRole("option", { name: choice }));
  }
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
  await waitFor(() =>
    expect(onSave).toHaveBeenCalledWith({
      v: 2,
      rules: [],
      git: "approve_delete",
      databases: "approve",
      cloud: "approve",
      mcp: "rules",
    }),
  );
});

test("saving limits that limit nothing leaves the agent without limits", async () => {
  const onSave = vi.fn(async () => {});
  const open = { v: 2, rules: [], git: "allow", databases: "allow", cloud: "allow", mcp: "rules" } as const;
  const { rerender } = render(<AgentLimits agent="ci-bot" limits={null} onSave={onSave} />);
  fireEvent.click(screen.getByRole("button", { name: "Limit what this agent can do" }));
  fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(onSave).not.toHaveBeenCalled();
  rerender(<AgentLimits agent="ci-bot" limits={{ ...open, rules: [] }} onSave={onSave} />);
  fireEvent.click(screen.getByRole("button", { name: "Change limits" }));
  fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
  await waitFor(() => expect(onSave).toHaveBeenCalledWith(null));
});

test("one choice is saved as ordinary limits, and is read back as that choice", async () => {
  const onSave = vi.fn(async (_: Limits | null) => {});
  const { rerender } = render(<AgentLimits agent="ci-bot" limits={null} onSave={onSave} />);
  for (const [name, preset] of [
    [/^Read only, ask before changes/, "read_only"],
    [/^Ask before deletes/, "deletes"],
    [/^Ask every time/, "every_time"],
  ] as const) {
    fireEvent.click(screen.getByRole("button", { name: /Limit what this agent can do|Change limits/ }));
    fireEvent.click(screen.getByRole("radio", { name }));
    expect(screen.queryByLabelText("Git")).toBeNull();
    onSave.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
    await waitFor(() => expect(onSave).toHaveBeenCalled());
    const saved = onSave.mock.calls[0]![0]!;
    expect(saved.v).toBe(2);
    expect(presetOf(saved)).toBe(preset);
    rerender(<AgentLimits agent="ci-bot" limits={saved} onSave={onSave} />);
    await waitFor(() => expect(screen.getByText(name)).toBeTruthy());
    expect(screen.getByText(/MCP servers follow their own access rules/)).toBeTruthy();
    expect(screen.queryByRole("list")).toBeNull();
  }
});

test("reads go through and deletes wait in the choices that say so", () => {
  const first = (rules: Limits["rules"], method: string) =>
    rules.find((r) => !r.methods?.length || r.methods.includes(method))?.effect;
  const readOnly = PRESETS.read_only.rules;
  expect(["GET", "HEAD", "OPTIONS"].map((m) => first(readOnly, m))).toEqual(["allow", "allow", "allow"]);
  expect(["POST", "PUT", "PATCH", "DELETE"].map((m) => first(readOnly, m))).toEqual(Array(4).fill("approve"));
  expect(first(PRESETS.deletes.rules, "DELETE")).toBe("approve");
  expect(first(PRESETS.deletes.rules, "POST")).toBe("allow");
  expect(first(PRESETS.every_time.rules, "GET")).toBe("approve");
});

test("custom rules start from the choice they replace", () => {
  render(<AgentLimits agent="ci-bot" limits={null} onSave={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Limit what this agent can do" }));
  fireEvent.click(screen.getByRole("radio", { name: /^Ask before deletes/ }));
  fireEvent.click(screen.getByRole("radio", { name: /^Custom rules/ }));
  expect(screen.getAllByLabelText("Methods").map((i) => (i as HTMLInputElement).value)).toEqual(["DELETE", ""]);
  expect(screen.getByLabelText("Git").textContent).toBe("Ask before deletes and force pushes");
});
