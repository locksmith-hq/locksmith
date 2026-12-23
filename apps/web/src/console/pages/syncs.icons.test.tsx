import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";

// Each provider shows its brand mark beside its name: in the connect form's System choice, the connections list and
// each sync row. A provider without a mark (one the console does not know yet) shows the neutral glyph instead.
const provider = (id: string, name: string) => ({
  id,
  name,
  category: "hosting",
  capabilities: { sync_out: true },
  auth: [{ method: "api-key", label: "API key", fields: [] }],
  config: [],
  scope: [],
  available: true,
});
const connection = (id: string, name: string, providerId: string) => ({
  id,
  project_id: "p1",
  name,
  provider: providerId,
  auth_method: "api-key",
  config: {},
  credentials: {},
  syncs: 1,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
});
const sync = (id: string, name: string, providerId: string) => ({
  id,
  project_id: "p1",
  environment_id: "e1",
  env: "staging",
  connection_id: "c1",
  name,
  provider: providerId,
  scope: {},
  options: { prefix: "", suffix: "", existing: "keep", deletion: "keep" },
  auto_sync: false,
  state: "ok",
  stale: false,
  managed: 0,
  last_error: null,
  last_report: null,
  last_run_at: null,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
});

const fake = {
  listIntegrationProviders: vi.fn(async () => [provider("vercel", "Vercel"), provider("acme-ci", "Acme CI")]),
  listConnections: vi.fn(async () => [connection("c1", "Web team", "vercel"), connection("c2", "Build", "acme-ci")]),
  listClusters: vi.fn(async () => []),
  listSyncs: vi.fn(async () => [sync("y1", "staging to web", "vercel"), sync("y2", "staging to build", "acme-ci")]),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  // Every connection here is the page's own project's.
  projectNameOf: () => undefined,
  projectIdOf: () => undefined,
}));

const { LiveSyncs, ProviderMark } = await import("./syncs");

const marks = (id: string) => document.querySelectorAll(`[data-slot="brand-icon"][data-provider="${id}"]`);

test("a known provider shows its brand mark, drawn in the text colour when it is one colour", () => {
  const { container } = render(<ProviderMark id="vercel" />);
  const mark = container.querySelector('[data-slot="brand-icon"]');
  expect(mark?.getAttribute("aria-hidden")).toBe("true");
  expect(mark?.hasAttribute("data-mono")).toBe(true);
});

test("an unknown provider shows the neutral glyph", () => {
  const { container } = render(<ProviderMark id="acme-ci" />);
  expect(container.querySelector('[data-slot="brand-icon"]')).toBeNull();
  expect(container.querySelector("svg")).not.toBeNull();
});

test("connections and syncs show each provider's mark next to its name", async () => {
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  // One in the connections list, one in the sync row.
  expect(marks("vercel")).toHaveLength(2);
  expect(marks("acme-ci")).toHaveLength(0);
  expect(screen.getAllByText("Acme CI").length).toBeGreaterThan(0);

  fireEvent.click(screen.getByRole("button", { name: "Connect a system" }));
  // The same catalog as Add connection on Integrations, each system with its company's mark.
  const dialog = await screen.findByRole("dialog", { name: "Add a connection" });
  expect(dialog.querySelector('[data-slot="brand-icon"][data-provider="vercel"]')).not.toBeNull();
});
