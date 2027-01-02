import { useState } from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { ProjectTab } from "./ProjectTab";
import type { Agent, Secret } from "./data";
import type { PageProps } from "./kit";
import { paid } from "./paid";
import { NOW } from "./time";

afterEach(() => {
  delete paid.pages["secrets/made"];
});

const agent = {
  name: "ci-deploy",
  description: "",
  icon: "s_terminal",
  machine: "",
  enrolled: NOW,
  lastSeen: NOW,
  profile: { type: "agent_identity", person: null, product: null, logo: null, block: null },
} as unknown as Agent;

test("a project's page can add the secret it made and open Give access with it chosen", async () => {
  paid.pages["secrets/made"] = ({ secrets }: PageProps) => (
    <button
      type="button"
      onClick={() => {
        secrets!.add({ id: "sec_made", env: "staging", name: "ORDERS_DB" });
        secrets!.give("sec_made");
      }}
    >
      Make one
    </button>
  );
  let now: Secret[] = [];
  function Page() {
    const [secrets, setSecrets] = useState<Secret[]>([]);
    now = secrets;
    return (
      <ProjectTab
        db={{ secrets, agents: [agent], paused: false, setSecrets, say: () => {} }}
        project="payments"
        tab="made"
      />
    );
  }
  render(<Page />);
  fireEvent.click(screen.getByRole("button", { name: "Make one" }));
  const dialog = await screen.findByRole("dialog");
  expect(now.map((s) => [s.id, s.project])).toEqual([["sec_made", "payments"]]);

  await waitFor(() =>
    expect(document.activeElement).toBe(within(dialog).getByPlaceholderText("Search users and agents")),
  );
  fireEvent.click(within(dialog).getByRole("option", { name: /ci-deploy/ }));
  fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
  const chosen = within(dialog).getByRole("list", { name: "Chosen keys, environments and projects" });
  expect(chosen.textContent).toContain("ORDERS_DB");
  fireEvent.click(within(dialog).getByRole("button", { name: "Next" }));
  fireEvent.click(within(dialog).getByRole("button", { name: /^Give/ }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(now[0]!.grants.map((g) => g.agent)).toEqual(["ci-deploy"]);
});
