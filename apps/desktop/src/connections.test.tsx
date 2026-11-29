import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { ConnectionsApi } from "@locksmith/control-plane-client";
import { Connections } from "./connections";
import * as api from "./api";

vi.mock("./api");
const m = vi.mocked(api);

const providers = [{ provider: "github", name: "GitHub", scopes: ["repo"], revoke_supported: true }];
const conn = {
  id: "c1",
  provider: "github",
  account_login: "alice",
  scopes: [],
  status: "connected",
  connected_at: "2026-11-29T10:00:00Z",
};
const fake = (conns: unknown[] = []) =>
  ({
    providers: vi.fn().mockResolvedValue(providers),
    connections: vi.fn().mockResolvedValue(conns),
    connect: vi.fn().mockResolvedValue({ authorize_url: "https://github.com/login/oauth/authorize?x=1" }),
    disconnect: vi.fn().mockResolvedValue({}),
  }) as unknown as ConnectionsApi;

beforeEach(() => {
  vi.resetAllMocks();
  m.controlPlane = { url: () => "http://127.0.0.1:8080", org: () => "", save: vi.fn() } as never;
  m.openExternal.mockResolvedValue(null);
});

test("Connect opens the authorize URL in the system browser", async () => {
  const a = fake();
  render(<Connections client={() => a} />);
  await userEvent.click(await screen.findByRole("button", { name: "Connect GitHub" }));
  await waitFor(() => expect(m.openExternal).toHaveBeenCalledWith("https://github.com/login/oauth/authorize?x=1"));
  expect(a.connect).toHaveBeenCalledWith({
    provider: "github",
    return_to: "http://127.0.0.1:8080#/settings/connections",
  });
});

test("the list refreshes when the window regains focus", async () => {
  const a = fake();
  render(<Connections client={() => a} />);
  await screen.findByText("You have not connected an account yet.");
  (a.connections as ReturnType<typeof vi.fn>).mockResolvedValue([conn]);
  window.dispatchEvent(new Event("focus"));
  expect(await screen.findByText(/alice/)).toBeInTheDocument();
});

test("disconnect asks first, then removes", async () => {
  const a = fake([conn]);
  render(<Connections client={() => a} />);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect alice" }));
  await waitFor(() => expect(a.disconnect).toHaveBeenCalledWith("c1"));
});
