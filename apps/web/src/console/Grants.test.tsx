import { useState } from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { Grants } from "./Grants";
import { projects, type Agent, type Secret } from "./data";
import { NOW } from "./time";

const agent = (name: string, type: "person" | "agent_identity", email?: string): Agent =>
  ({
    name,
    description: "",
    icon: "s_terminal",
    machine: "",
    enrolled: NOW,
    lastSeen: NOW,
    profile: {
      type,
      person: email ? { email } : null,
      product: null,
      logo: null,
      block: null,
    },
  }) as unknown as Agent;

const secret = (id: string, project: string, env: string, name: string, grants: Secret["grants"]): Secret => ({
  id,
  project,
  env,
  name,
  version: 1,
  updated: NOW,
  lastUsed: null,
  grants,
});

function Page({ start, services = true }: { start: Secret[]; services?: boolean }) {
  const [secrets, setSecrets] = useState(start);
  return (
    <Grants
      db={{
        secrets,
        agents: [
          agent("claude-code", "person", "ada@acme.example"),
          ...(services ? [agent("ci-deploy", "agent_identity")] : []),
        ],
        paused: false,
        setSecrets,
        say: () => {},
      }}
    />
  );
}

const sample = () => [
  secret("s1", "shop", "prod", "STRIPE_KEY", [
    { agent: "claude-code", expires: null, mode: "relay", given: NOW - 60 },
    { agent: "ci-deploy", expires: NOW + 3600, mode: "relay", given: NOW - 60 },
  ]),
  secret("s2", "shop", "dev", "DB_URL", [{ agent: "ci-deploy", expires: NOW + 30 * 86400, mode: "delegate" }]),
];

test("lists one row per grant, and the agent link from the agent panel filters to that agent", () => {
  location.hash = "#/access/grants";
  const { unmount } = render(<Page start={sample()} />);
  expect(screen.getAllByRole("checkbox", { name: /^Select (?!all rows)/ })).toHaveLength(3);
  expect(screen.getByText("Delegated credentials")).toBeTruthy();
  unmount();

  location.hash = "#/access/grants/ci-deploy";
  render(<Page start={sample()} />);
  expect(screen.getAllByRole("checkbox", { name: /^Select (?!all rows)/ })).toHaveLength(2);
  expect(screen.queryByRole("checkbox", { name: /claude-code/ })).toBeNull();
});

test("search narrows the rows and says when nothing matches", () => {
  location.hash = "#/access/grants";
  render(<Page start={sample()} />);
  fireEvent.change(screen.getByRole("searchbox", { name: "Search grants" }), { target: { value: "db_url" } });
  expect(screen.getAllByRole("checkbox", { name: /^Select (?!all rows)/ })).toHaveLength(1);
  fireEvent.change(screen.getByRole("searchbox", { name: "Search grants" }), { target: { value: "nothing" } });
  expect(screen.getByText("No grant matches")).toBeTruthy();
});

test("bulk revoke removes every ticked grant after a confirmation", async () => {
  location.hash = "#/access/grants";
  render(<Page start={sample()} />);
  for (const box of screen.getAllByRole("checkbox", { name: /ci-deploy/ })) fireEvent.click(box);
  const bar = screen.getByRole("toolbar");
  expect(within(bar).getByText("2")).toBeTruthy();
  fireEvent.click(within(bar).getByRole("button", { name: "Revoke" }));
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByText("Revoke 2 grants?")).toBeTruthy();
  fireEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));
  await waitFor(() => expect(screen.getAllByRole("checkbox", { name: /^Select (?!all rows)/ })).toHaveLength(1));
  expect(screen.queryByRole("checkbox", { name: /ci-deploy/ })).toBeNull();
});

test("the Users tab lists keys given to users", () => {
  location.hash = "#/access/grants/~users";
  render(<Page start={sample()} />);
  expect(screen.getByText("Lea Fischer")).toBeTruthy();
  expect(screen.getByText("All secrets")).toBeTruthy();
  expect(screen.getByText("Use and change")).toBeTruthy();
});

test("Give access gives several users and agents keys and whole projects in one go, with a summary first", async () => {
  location.hash = "#/access/grants/~users";
  render(<Page start={sample()} />);
  const before = screen.getAllByRole("row").length;
  const project = projects[0]!.id;

  fireEvent.click(screen.getByRole("button", { name: "Give access" }));
  const sheet = await screen.findByRole("dialog");
  // The Users tab opens the picker on users; typing narrows it, and each result says whether it is a user or an agent.
  const search = within(sheet).getByRole("combobox", { name: "Search users and agents" });
  fireEvent.change(search, { target: { value: "tomer" } });
  const tomer = await within(sheet).findByRole("option", { name: /Tomer Levy/ });
  expect(within(tomer).getByText("User")).toBeTruthy();
  fireEvent.click(tomer);
  // More than one: an agent too.
  fireEvent.click(within(sheet).getByRole("radio", { name: "All" }));
  fireEvent.change(search, { target: { value: "ci-deploy" } });
  fireEvent.click(await within(sheet).findByRole("option", { name: /ci-deploy/ }));
  expect(
    within(within(sheet).getByRole("list", { name: "Chosen users and agents" })).getAllByRole("listitem"),
  ).toHaveLength(2);

  fireEvent.click(within(sheet).getByRole("button", { name: "Next" }));
  // A key and a whole project.
  const what = within(sheet).getByRole("combobox", { name: "Search keys, environments and projects" });
  fireEvent.change(what, { target: { value: "DB_URL" } });
  fireEvent.click(await within(sheet).findByRole("option", { name: /DB_URL/ }));
  fireEvent.change(what, { target: { value: `${project} every environment` } });
  fireEvent.click(await within(sheet).findByRole("option", { name: /All secrets in every environment/ }));
  expect(within(sheet).getByText(/secrets added later are included/i)).toBeTruthy();

  fireEvent.click(within(sheet).getByRole("button", { name: "Next" }));
  expect(within(sheet).getByText("4 grants to give")).toBeTruthy();
  expect(
    within(sheet).getByText(
      (t) =>
        t.startsWith(
          `Tomer Levy and ci-deploy will be able to use DB_URL in shop/dev and all secrets in ${project}.`,
        ) && t.includes("Secrets added later"),
    ),
  ).toBeTruthy();
  fireEvent.click(within(sheet).getByRole("button", { name: "Give access" }));
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(before + 2));
  expect(screen.getAllByText("Tomer Levy").length).toBeGreaterThan(0);

  // The agent's whole project shows on the Agents tab.
  fireEvent.mouseDown(screen.getByRole("tab", { name: /Agents/ }), { button: 0 });
  expect(screen.getByText("Whole environments and projects")).toBeTruthy();
  expect(screen.getAllByText("All secrets in every environment").length).toBeGreaterThan(0);
});

test("an agent a user connected takes keys only", async () => {
  location.hash = "#/access/grants";
  render(<Page start={sample()} services={false} />);
  fireEvent.click(screen.getByRole("button", { name: "Give access" }));
  const sheet = await screen.findByRole("dialog");
  fireEvent.change(within(sheet).getByRole("combobox", { name: "Search users and agents" }), {
    target: { value: "claude-code" },
  });
  fireEvent.click(await within(sheet).findByRole("option", { name: /claude-code/ }));
  fireEvent.click(within(sheet).getByRole("button", { name: "Next" }));
  const what = within(sheet).getByRole("combobox", { name: "Search keys, environments and projects" });
  fireEvent.change(what, { target: { value: `${projects[0]!.id} every environment` } });
  fireEvent.click(await within(sheet).findByRole("option", { name: /All secrets in every environment/ }));
  expect(within(sheet).getByText(/keys only/)).toBeTruthy();
  fireEvent.click(within(sheet).getByRole("button", { name: "Next" }));
  // It stays on this step.
  expect(within(sheet).queryByRole("button", { name: "Give access" })).toBeNull();
});

test("the filters sit behind one Filter button, and each pick shows as a chip that removes it", async () => {
  location.hash = "#/access/grants";
  render(<Page start={sample()} />);
  const bar = screen.getByRole("group", { name: "Filters" });
  // One button for every filter, not a button per filter.
  expect(
    within(bar)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Filter"]);
  fireEvent.click(within(bar).getByRole("button", { name: "Filter" }));
  const pop = await screen.findByRole("dialog", { name: "Filters" });
  const agents = within(pop).getByRole("group", { name: "Agent" });
  fireEvent.click(within(agents).getByRole("checkbox", { name: "ci-deploy" }));
  expect(screen.getAllByRole("checkbox", { name: /^Select (?!all rows)/ })).toHaveLength(2);
  expect(within(bar).getByText("Agent: ci-deploy")).toBeTruthy();
  fireEvent.click(within(bar).getByRole("button", { name: "Remove Agent: ci-deploy" }));
  expect(screen.getAllByRole("checkbox", { name: /^Select (?!all rows)/ })).toHaveLength(3);
  expect(within(bar).queryByText("Agent: ci-deploy")).toBeNull();
});

test("the agent link from the agent panel shows its filter as a chip", () => {
  location.hash = "#/access/grants/ci-deploy";
  render(<Page start={sample()} />);
  expect(screen.getByText("Agent: ci-deploy")).toBeTruthy();
});

test("the Given column is left out when no grant has a date", () => {
  location.hash = "#/access/grants";
  const { unmount } = render(<Page start={sample()} />);
  expect(screen.getByRole("button", { name: "Given" })).toBeTruthy();
  unmount();
  const undated = sample().map((s) => ({ ...s, grants: s.grants.map(({ given: _, ...g }) => g) }));
  render(<Page start={undated} />);
  expect(screen.queryByRole("button", { name: "Given" })).toBeNull();
  expect(screen.queryByText("Unknown")).toBeNull();
});
