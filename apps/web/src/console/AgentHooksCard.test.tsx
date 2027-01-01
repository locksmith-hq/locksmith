import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AgentHooksCard } from "./AgentHooksCard";

const api = vi.hoisted(() => ({ required: false, refuse: "", toasts: [] as string[] }));
vi.mock("./live", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./live")>()),
  send: async (call: (r: Record<string, (on: boolean) => Promise<unknown>>) => Promise<unknown>) =>
    call({
      agentHooks: async () => ({ required: api.required }),
      setAgentHooks: async (required) => {
        if (api.refuse) throw new Error(api.refuse);
        api.required = required;
        return { required };
      },
    }),
}));
vi.mock("sonner", () => ({
  toast: { success: (t: string) => api.toasts.push(t), error: (t: string) => api.toasts.push(t) },
}));

beforeEach(() => Object.assign(api, { required: false, refuse: "", toasts: [] }));
afterEach(cleanup);

const control = () => screen.getByRole("switch", { name: "Require agent hooks" }) as HTMLButtonElement;
const isOn = () => control().getAttribute("aria-checked") === "true";

it("an admin requires agent hooks and leaves it to each user again", async () => {
  render(<AgentHooksCard canManage />);
  await waitFor(() => expect(control().disabled).toBe(false));
  expect(isOn()).toBe(false);
  fireEvent.click(control());
  expect(await screen.findByText(/they cannot turn it off/)).toBeTruthy();
  expect(api.required).toBe(true);
  await waitFor(() => expect(control().disabled).toBe(false));
  fireEvent.click(control());
  await waitFor(() => expect(isOn()).toBe(false));
  expect(api.toasts).toEqual(["Agent hooks are required", "Each user decides about agent hooks"]);
});

it("a change the server refuses is said, and the switch stays", async () => {
  api.refuse = "You may not do that.";
  render(<AgentHooksCard canManage />);
  await waitFor(() => expect(control().disabled).toBe(false));
  fireEvent.click(control());
  await waitFor(() => expect(api.toasts).toEqual(["You may not do that."]));
  expect(isOn()).toBe(false);
});

it("members see it and cannot change it", async () => {
  api.required = true;
  render(<AgentHooksCard canManage={false} />);
  await waitFor(() => expect(isOn()).toBe(true));
  expect(control().disabled).toBe(true);
  expect(screen.getByText(/Only owners and admins change this\./)).toBeTruthy();
});
