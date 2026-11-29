import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { OAuthError, sampleConnectionsApi, type ConnectionsApi } from "@locksmith/control-plane-client";
import { ConnectionsView, UseMyConnection } from "./connections";

const view = (api: ConnectionsApi, extra: Partial<React.ComponentProps<typeof ConnectionsView>> = {}) =>
  render(<ConnectionsView api={api} returnTo="http://console/#/settings/connections" say={() => {}} {...extra} />);

describe("Connections page", () => {
  it("shows the loading state, then the person's connections", async () => {
    view(sampleConnectionsApi());
    expect(screen.getByRole("status", { name: "Loading connections" })).toBeInTheDocument();
    expect(await screen.findByText(/alice-dev/)).toBeInTheDocument();
    expect(screen.getByText(/Needs reconnecting/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
  });

  it("says so when you have not connected anything", async () => {
    view(sampleConnectionsApi({ connections: [] }));
    expect(await screen.findByText("You have not connected an account yet.")).toBeInTheDocument();
  });

  it("shows an empty state when no provider is enabled", async () => {
    view(sampleConnectionsApi({ providers: [], connections: [] }));
    expect(await screen.findByText(/No providers are set up/)).toBeInTheDocument();
  });

  it("explains a 403 without a retry", async () => {
    const api = { ...sampleConnectionsApi(), providers: async () => Promise.reject(new OAuthError(403, null)) };
    view(api);
    expect(await screen.findByRole("alert")).toHaveTextContent("You do not have access to connections.");
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });

  it("offers a retry on another error", async () => {
    const api = { ...sampleConnectionsApi(), connections: async () => Promise.reject(new OAuthError(500, null)) };
    view(api);
    expect(await screen.findByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("Connect opens the provider's authorize URL", async () => {
    const open = vi.fn();
    view(sampleConnectionsApi(), { open });
    fireEvent.click(await screen.findByRole("button", { name: "Connect Google" }));
    await waitFor(() => expect(open).toHaveBeenCalledOnce());
    expect(open.mock.calls[0]![0]).toContain("google.example/authorize");
  });

  it("confirms a returning flow and lists the new connection", async () => {
    const api = sampleConnectionsApi({ connections: [] });
    const { flow_id } = await api.connect({ provider: "github", return_to: "x" });
    view(api, { callback: { flow: flow_id, result: "pending_confirm" } });
    fireEvent.click(await screen.findByRole("button", { name: "Confirm connection" }));
    expect(await screen.findByText(/alice-dev/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm connection" })).toBeNull();
  });

  it("clears the callback from the address once read", async () => {
    const clear = vi.fn();
    view(sampleConnectionsApi(), { callback: { flow: "f", result: "pending_confirm" }, clear });
    await screen.findByText(/alice-dev/);
    expect(clear).toHaveBeenCalledOnce();
  });

  it("Reconnect starts a new flow for the provider", async () => {
    const open = vi.fn();
    view(sampleConnectionsApi(), { open });
    fireEvent.click(await screen.findByRole("button", { name: "Reconnect" }));
    await waitFor(() => expect(open.mock.calls[0]![0]).toContain("slack.example/authorize"));
  });

  it("Disconnect on a revocable provider drops the connection", async () => {
    view(sampleConnectionsApi());
    fireEvent.click((await screen.findAllByRole("button", { name: "Disconnect" }))[0]!);
    fireEvent.click(screen.getByRole("button", { name: /Disconnect alice-dev/ }));
    await waitFor(() => expect(screen.queryByText(/alice-dev/)).toBeNull());
  });

  it("shows why a callback failed", async () => {
    view(sampleConnectionsApi(), { callback: { flow: "f", result: "wrong_person" } });
    expect(await screen.findByText(/started by someone else/)).toBeInTheDocument();
  });

  it("Disconnect names the revoke-at-provider step when the provider cannot revoke", async () => {
    const api = sampleConnectionsApi({ connections: [] });
    const { flow_id } = await api.connect({ provider: "atlassian", return_to: "x" });
    await api.confirm(flow_id);
    view(api);
    fireEvent.click(await screen.findByRole("button", { name: "Disconnect" }));
    expect(screen.getByText(/revoke at provider/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Disconnect alice-dev/ }));
    expect(await screen.findByRole("status")).toHaveTextContent(/revoke at provider/);
  });
});

describe("Use my connection", () => {
  it("gives an agent one of your connected accounts", async () => {
    const api = sampleConnectionsApi();
    const say = vi.fn();
    const onClose = vi.fn();
    render(<UseMyConnection api={api} say={say} onClose={onClose} />);
    fireEvent.click(await screen.findByRole("button", { name: "Give access" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect((await api.grants()).length).toBe(1);
    expect(say.mock.calls[0]![0]).toMatch(/can now use your GitHub connection/);
  });

  it("explains a 403", async () => {
    const api = { ...sampleConnectionsApi(), connections: async () => Promise.reject(new OAuthError(403, null)) };
    render(<UseMyConnection api={api} say={() => {}} onClose={() => {}} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("do not have access");
  });

  it("points to Connections when you have none", async () => {
    render(<UseMyConnection api={sampleConnectionsApi({ connections: [] })} say={() => {}} onClose={() => {}} />);
    expect(await screen.findByRole("link", { name: "Connect one" })).toHaveAttribute("href", "#/settings/connections");
  });
});
