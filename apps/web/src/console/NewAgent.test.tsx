import { act, fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { NewAgent, agentSlug, cidrProblem, type NewAgentDb } from "./NewAgent";
import { projects } from "./data";

function open(agents: NewAgentDb["agents"] = []) {
  const db: NewAgentDb = {
    agents,
    secrets: [],
    setAgents: vi.fn(),
    setSecrets: vi.fn(),
    say: vi.fn(),
  };
  const onClose = vi.fn();
  render(<NewAgent db={db} onClose={onClose} />);
  return { db, onClose };
}

const next = (name = /^(Next|Skip)$/) => fireEvent.click(screen.getByRole("button", { name }));
const current = () => screen.getByRole("list", { name: "New agent steps" }).querySelector('[aria-current="step"]');

test("name and purpose are both needed before the next step", () => {
  open([{ name: "ci-deploy" } as NewAgentDb["agents"][number]]);
  next();
  expect(screen.getByText("Give the agent a name.")).toBeTruthy();
  expect(screen.getByText("Say what the agent is for.")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "CI Deploy" } });
  next();
  expect(screen.getByText("An agent named ci-deploy already exists.")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "nightly sync" } });
  fireEvent.change(screen.getByLabelText("Purpose"), { target: { value: "Syncs billing at night" } });
  expect(screen.getByText(/^Saved as/).textContent).toContain("nightly-sync");
  next();
  expect(current()?.textContent).toContain("Projects");
});

test("projects, access and sign-in can be skipped, and the review says so", async () => {
  const { db, onClose } = open();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "ci" } });
  fireEvent.change(screen.getByLabelText("Purpose"), { target: { value: "Runs the tests" } });
  next();
  next(/^Skip$/); // projects
  next(/^Skip$/); // access
  next(/^Next$/); // sign-in
  expect(screen.getByText("None yet")).toBeTruthy();
  expect(screen.getByText("Any address")).toBeTruthy();
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Create agent" })));
  expect(screen.getByRole("heading", { name: "Connect ci" })).toBeTruthy();
  expect(screen.getByRole("group", { name: "Settings for ci" }).textContent).toContain("LOCKSMITH_AGENT_ID=agt_");
  fireEvent.click(screen.getByRole("radio", { name: "With the smith CLI" }));
  expect(screen.getByLabelText("Access key for ci")).toBeTruthy();
  expect(db.setAgents).toHaveBeenCalled();
  // Shown once, so only its own button closes it.
  expect(screen.queryByRole("button", { name: "Close" })).toBeNull();
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
  expect(onClose).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "I have copied it" }));
  expect(onClose).toHaveBeenCalled();
});

test("picked projects narrow the access step to them", () => {
  open();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "ci" } });
  fireEvent.change(screen.getByLabelText("Purpose"), { target: { value: "Runs the tests" } });
  next();
  const [first, second] = projects;
  fireEvent.click(screen.getByRole("checkbox", { name: new RegExp(`^${first!.id}`) }));
  next(/^Next$/);
  const offered = screen.getAllByRole("option").map((o) => o.textContent);
  expect(offered.some((t) => t!.includes(first!.id))).toBe(true);
  expect(offered.some((t) => t!.includes(second!.id))).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  next();
  next(/^Next$/);
  next(/^Skip$/);
  next(/^Next$/);
  // The review lists only what is saved: the projects only narrowed the access step.
  expect(screen.queryByText("Projects", { selector: "dt" })).toBeNull();
});

test("agent names and IP ranges", () => {
  expect(agentSlug(" CI Deploy ")).toBe("ci-deploy");
  expect(cidrProblem("203.0.113.0/24")).toBeUndefined();
  expect(cidrProblem("10.0.0.1")).toBeUndefined();
  expect(cidrProblem("2001:db8::/32")).toBeUndefined();
  expect(cidrProblem("300.1.1.1")).toBeTruthy();
  expect(cidrProblem("10.0.0.0/33")).toBeTruthy();
  expect(cidrProblem("example.com")).toBeTruthy();
  expect(cidrProblem("10.0.0.1/24")).toBe("10.0.0.1/24 has host bits set: use 10.0.0.0/24.");
  expect(cidrProblem("1:2")).toBeTruthy();
  expect(cidrProblem(":")).toBeTruthy();
  expect(cidrProblem("::1")).toBeUndefined();
});
