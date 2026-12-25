import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const cluster = {
  id: "k1",
  name: "Production EKS",
  project_id: "p1",
  environment_id: "e1",
  env: "staging",
  created_by: null,
  created_at: "2026-12-23T08:00:00Z",
  last_pulled_at: null,
};
const fake = {
  listClusters: vi.fn(async () => [cluster]),
  addCluster: vi.fn(async (_p: string, env: string, name: string) => ({
    cluster: { ...cluster, id: "k2", env, name },
    token: "lskc_example",
    url: "https://locksmith.example.test",
  })),
  removeCluster: vi.fn(async () => undefined),
};
vi.mock("./live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
}));
vi.mock("./pages/lifecycleStore", () => ({ envsOf: () => ["staging", "production"] }));

const { KubernetesClusters, installCommands, kubernetesName } = await import("./KubernetesClusters");

test("the names in the commands are ones Kubernetes takes", () => {
  expect(kubernetesName("My Shop", "Staging_2")).toBe("my-shop-staging-2");
  expect(kubernetesName("é", "")).toBe("locksmith");
  const { install, token } = installCommands("https://l.example.test", "a".repeat(63));
  expect(install.match(/helm install (\S+)/)![1]!.length).toBeLessThanOrEqual(53);
  expect(token).toContain("--from-file=token=/dev/stdin");
});

test("adding a cluster shows its token once, and no command holds the token", async () => {
  render(<KubernetesClusters project="billing" say={vi.fn()} />);
  expect(await screen.findByText("Production EKS")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Add cluster" }));
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Dev cluster" } });
  fireEvent.submit(screen.getByRole("form", { name: "Add a Kubernetes cluster" }));
  const token = (await screen.findByLabelText("Cluster token")) as HTMLInputElement;
  expect(token.value).toBe("lskc_example");
  expect(fake.addCluster).toHaveBeenCalledWith("billing", "staging", "Dev cluster");
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("--set url=https://locksmith.example.test");
  expect(dialog.textContent).not.toContain("lskc_example");
  fireEvent.click(within(dialog).getByRole("button", { name: "Done" }));
  await waitFor(() => expect(screen.queryByLabelText("Cluster token")).toBeNull());
  expect(screen.getByText("Dev cluster")).toBeTruthy();
});

test("a cluster shows when it last pulled", async () => {
  const last_pulled_at = new Date(Date.now() - 2 * 3600_000 - 60_000).toISOString();
  fake.listClusters.mockResolvedValueOnce([{ ...cluster, last_pulled_at } as never]);
  render(<KubernetesClusters project="billing" say={vi.fn()} />);
  expect(await screen.findByText("2h ago")).toBeTruthy();
});

test("a cluster is removed after a confirmation", async () => {
  const say = vi.fn();
  render(<KubernetesClusters project="billing" say={say} />);
  fireEvent.keyDown(await screen.findByRole("button", { name: "Actions for Production EKS" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Remove" }));
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed Production EKS"));
  expect(fake.removeCluster).toHaveBeenCalledWith("k1");
});
