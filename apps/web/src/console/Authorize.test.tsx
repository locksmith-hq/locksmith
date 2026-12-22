import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { Authorize, type Consent, readHubRequest } from "./Authorize";
import { readRequest } from "./Connect";

const client = (n: string) =>
  `lsc_${btoa(JSON.stringify({ n, r: ["http://localhost/callback"] }))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")}`;
const search = `?${new URLSearchParams({
  response_type: "code",
  client_id: client("Any app"),
  redirect_uri: "http://localhost:53682/callback",
  code_challenge: "A".repeat(43),
  code_challenge_method: "S256",
  state: "st",
  resource: "https://hub.test/mcp",
  scope: "secrets:view",
}).toString()}`;
const base = readRequest(search);
if ("error" in base) throw new Error(base.error);
const request = readHubRequest(base, search)!;

const app = { clientName: request.clientName, returnsTo: request.returnsTo };

const consent = (over: Partial<Consent> = {}): Consent => ({
  role: "member",
  areas: [
    {
      area: "projects",
      title: "Projects and environments",
      summary: "p",
      sensitive: false,
      levels: ["none", "view", "change"],
    },
    {
      area: "secrets",
      title: "Secrets",
      summary: "s",
      sensitive: false,
      levels: ["none", "view", "change_only", "change"],
    },
    {
      area: "agent_access",
      title: "Agent access",
      summary: "a",
      sensitive: true,
      levels: ["none", "view"],
    },
  ],
  projects: [
    {
      id: "p1",
      name: "payments-api",
      environments: [
        { id: "e1", name: "development", production: false },
        { id: "e2", name: "production", production: true },
      ],
    },
    {
      id: "p2",
      name: "web-app",
      environments: [{ id: "e3", name: "development", production: false }],
    },
  ],
  requested: {
    levels: { secrets: "view" },
    environment_ids: ["e1"],
    project_ids: [],
  },
  current: null,
  ...over,
});

test("the hub request needs a resource", () => {
  expect(request.resource).toBe("https://hub.test/mcp");
  expect(readHubRequest(base, "?client_id=x")).toBeNull();
});

test("shows only what the role can authorize, names no app in its heading and no length", async () => {
  render(
    <Authorize
      app={app}
      orgs={[{ id: "o", name: "Acme" }]}
      person="Tomer"
      load={async () => consent()}
      authorize={vi.fn()}
    />,
  );
  await screen.findByText("Secrets");
  expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Authorize access to your Locksmith account");
  expect(screen.queryByText(/days/)).toBeNull();
  // A member can only view agent access: the change level is not shown at all.
  const agent = screen.getByRole("radiogroup", { name: "Agent access" });
  expect(agent).not.toHaveTextContent("View and change");
});

test("Authorize sends the chosen levels and places and goes back to the app", async () => {
  const authorize = vi.fn(async () => ({
    redirect_to: "http://localhost:53682/callback?code=c",
  }));
  const navigate = vi.fn();
  render(
    <Authorize
      app={app}
      orgs={[{ id: "o", name: "Acme" }]}
      person="Tomer"
      load={async () => consent()}
      authorize={authorize}
      navigate={navigate}
    />,
  );
  await screen.findByText("Secrets");
  // The app asked for development of payments-api; add web-app too.
  fireEvent.click(screen.getByText("web-app"));
  fireEvent.click(screen.getByRole("button", { name: "Authorize" }));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("http://localhost:53682/callback?code=c"));
  expect(authorize).toHaveBeenCalledWith("o", {
    levels: { projects: "none", secrets: "view", agent_access: "none" },
    places: [
      { project_id: "p1", environment_id: "e1" },
      { project_id: "p2", environment_id: "e3" },
    ],
  });
});

test("asking again opens with what the app has and marks the new place", async () => {
  render(
    <Authorize
      app={app}
      orgs={[{ id: "o", name: "Acme" }]}
      person="Tomer"
      load={async () =>
        consent({
          current: {
            connection_id: "c",
            levels: { projects: "view" },
            places: [{ project_id: "p2", environment_id: "e3" }],
            expires_at: "2027-02-18T00:00:00Z",
          },
        })
      }
      authorize={vi.fn()}
    />,
  );
  await screen.findByText(/New request:/);
  expect(screen.getByText(/payments-api \(development\)/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Authorize the new access" })).toBeEnabled();
});

test("Authorize waits until an environment is picked", async () => {
  render(
    <Authorize
      app={app}
      orgs={[{ id: "o", name: "Acme" }]}
      person="Tomer"
      load={async () =>
        consent({
          requested: { levels: {}, environment_ids: [], project_ids: [] },
        })
      }
      authorize={vi.fn()}
    />,
  );
  await screen.findByText("Pick at least one environment to continue.");
  expect(screen.getByRole("button", { name: "Authorize" })).toBeDisabled();
});

test("it says what the app calls itself, that nobody checked the name, and where the person goes back to", async () => {
  render(
    <Authorize
      app={app}
      orgs={[{ id: "o", name: "Acme" }]}
      person="Tomer"
      load={async () => consent()}
      authorize={vi.fn()}
    />,
  );
  expect(screen.getByText(/The app calls itself/).textContent).toBe(
    "The app calls itself Any app and returns you to this computer.",
  );
  expect(screen.getByText("Name not verified")).toBeTruthy();
  expect((await screen.findByRole("heading", { level: 1 })).textContent).not.toContain("Any app");
});
