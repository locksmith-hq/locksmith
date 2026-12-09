import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { EmailCodeForm, type CodeApi, type CodeStatus } from "./EmailCode";

const base: CodeStatus = { proven: false, ask_every_sign_in: false, email_hint: "t•••@acme.test", can_send: true };

function fake(over: Partial<CodeApi> = {}): CodeApi {
  return {
    status: vi.fn(async () => base),
    send: vi.fn(async () => ({ ...base, code_expires_at: new Date(Date.now() + 600_000).toISOString() })),
    verify: vi.fn(async () => ({ ...base, proven: true })),
    ...over,
  };
}

test("sends a code when it opens, then a right code finishes", async () => {
  const api = fake();
  const done = vi.fn();
  render(<EmailCodeForm api={api} done={done} />);
  await waitFor(() => expect(api.send).toHaveBeenCalledTimes(1));
  expect(await screen.findByText("t•••@acme.test")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Code"), { target: { value: "123 456" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(done).toHaveBeenCalled());
  expect(api.verify).toHaveBeenCalledWith("123456");
});

test("a code still live after a reload is not sent again", async () => {
  const live = { ...base, code_expires_at: new Date(Date.now() + 300_000).toISOString() };
  const api = fake({ status: vi.fn(async () => live) });
  render(<EmailCodeForm api={api} done={vi.fn()} />);
  await screen.findByText("t•••@acme.test");
  expect(api.send).not.toHaveBeenCalled();
});

test("a wrong code shows the reason and clears the field", async () => {
  const api = fake({ verify: vi.fn(async () => Promise.reject(new Error("That code is not right. 4 tries left."))) });
  render(<EmailCodeForm api={api} done={vi.fn()} />);
  await waitFor(() => expect(api.send).toHaveBeenCalled());
  const input = screen.getByLabelText("Code") as HTMLInputElement;
  fireEvent.change(input, { target: { value: "000000" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByText("That code is not right. 4 tries left.")).toBeTruthy();
  expect(input.value).toBe("");
});

test("without email it says so and sends nothing", async () => {
  const api = fake({ status: vi.fn(async () => ({ ...base, can_send: false })) });
  render(<EmailCodeForm api={api} done={vi.fn()} />);
  expect(await screen.findByText(/cannot send email/)).toBeTruthy();
  expect(api.send).not.toHaveBeenCalled();
});

test("an already proven sign-in goes straight on", async () => {
  const done = vi.fn();
  render(<EmailCodeForm api={fake({ status: vi.fn(async () => ({ ...base, proven: true })) })} done={done} />);
  await waitFor(() => expect(done).toHaveBeenCalled());
});
