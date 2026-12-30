import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import {
  EmailCodeForm,
  EmailCodePage,
  InviteConfirmPage,
  InviteRefusedPage,
  STEP_UP,
  stepUpApi,
  type CodeApi,
  type CodeStatus,
} from "./EmailCode";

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
  const input = screen.getByLabelText("Code");
  input.focus();
  // Pasted straight from the email, with its space: every box fills and the code goes off by itself.
  fireEvent.paste(input, { clipboardData: { getData: () => "123 456" } });
  await waitFor(() => expect(done).toHaveBeenCalled());
  expect(api.verify).toHaveBeenCalledWith("123456");
  expect(api.verify).toHaveBeenCalledTimes(1);
});

test("a code entered before the API has answered the send is checked once it has", async () => {
  let answer = (_: CodeStatus) => {};
  const api = fake({ send: vi.fn(() => new Promise<CodeStatus>((ok) => (answer = ok))) });
  const done = vi.fn();
  render(<EmailCodeForm api={api} done={done} />);
  await waitFor(() => expect(api.send).toHaveBeenCalledTimes(1));
  // The email is already there: mail is quicker than the answer to the call that sent it.
  fireEvent.change(screen.getByLabelText("Code"), { target: { value: "123456" } });
  expect(api.verify).not.toHaveBeenCalled();
  answer(base);
  await waitFor(() => expect(done).toHaveBeenCalled());
  expect(api.verify).toHaveBeenCalledTimes(1);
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

test("letters are not taken, and Continue with fewer than 6 digits says what is missing", async () => {
  const api = fake();
  render(<EmailCodeForm api={api} done={vi.fn()} />);
  await waitFor(() => expect(api.send).toHaveBeenCalled());
  const input = screen.getByLabelText("Code") as HTMLInputElement;
  fireEvent.change(input, { target: { value: "12a" } });
  expect(input.value).toBe("");
  fireEvent.change(input, { target: { value: "123" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByText("Enter the 6 digits from the email.")).toBeTruthy();
  expect(api.verify).not.toHaveBeenCalled();
});

test("an invite for another address names the account and offers another one", () => {
  const signOut = vi.fn();
  render(<InviteRefusedPage email="eve@acme.test" signOut={signOut} />);
  expect(screen.getByText(/You are signed in as eve@acme.test/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Sign out and use another account" }));
  expect(signOut).toHaveBeenCalled();
});

test("a sign-in pass is offered only when the workspace asks for the code, not when the user turned it on", async () => {
  const { unmount } = render(<EmailCodePage api={fake()} done={vi.fn()} signOut={vi.fn()} />);
  expect(await screen.findByText(/Ask an owner or admin of the workspace for a sign-in pass/)).toBeTruthy();
  unmount();
  const own = { ...base, ask_every_sign_in: true };
  render(
    <EmailCodePage
      api={fake({ status: vi.fn(async () => own), send: vi.fn(async () => own) })}
      done={vi.fn()}
      signOut={vi.fn()}
    />,
  );
  expect(await screen.findByText(/a sign-in pass does not skip them/)).toBeTruthy();
  expect(screen.queryByText(/Ask an owner or admin/)).toBeNull();
});

test("a step-up asks for a new code even on a proven sign-in", async () => {
  // What a change behind a step-up answers (problem type), for the page that makes it.
  expect(STEP_UP).toBe("urn:locksmith:problem:step-up-required");
  const calls: string[] = [];
  const send = vi.fn(async (method: string, path: string) => {
    calls.push(`${method} ${path}`);
    if (path.endsWith("/verify")) return { ...base, proven: true };
    if (path.endsWith("/step-up")) return { ...base, code_expires_at: new Date(Date.now() + 600_000).toISOString() };
    return { ...base, proven: true };
  });
  const api = stepUpApi(send);
  expect((await api.status()).proven).toBe(false);
  await api.send();
  await api.verify("123456");
  expect(calls).toEqual([
    "GET /v1/me/sign-in-code",
    "POST /v1/me/sign-in-code/step-up",
    "POST /v1/me/sign-in-code/verify",
  ]);
});

test("with an authenticator app no email is sent, and a recovery code works in its place", async () => {
  const app = { ...base, authenticator: true, can_send: false, ask_every_sign_in: true, recovery_codes_left: 10 };
  const api = fake({ status: vi.fn(async () => app), verify: vi.fn(async () => ({ ...app, proven: true })) });
  const done = vi.fn();
  render(<EmailCodePage api={api} done={done} signOut={vi.fn()} />);
  expect(await screen.findByRole("heading", { name: "Enter your code" })).toBeTruthy();
  expect(screen.getByText(/your authenticator app shows/)).toBeTruthy();
  expect(screen.queryByText(/new code/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Use a recovery code" }));
  fireEvent.change(screen.getByLabelText("Recovery code"), { target: { value: "ABCD-EFGH-JKLM-NPQR" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(done).toHaveBeenCalled());
  expect(api.verify).toHaveBeenCalledWith("ABCD-EFGH-JKLM-NPQR");
  expect(api.send).not.toHaveBeenCalled();
});

test("an invite opened while signed in asks before joining, and one for another address cannot be joined", () => {
  const act = { join: vi.fn(), notNow: vi.fn(), signOut: vi.fn() };
  const invite = { email: "mia@acme.test", workspace: "Acme", role: "member" };
  const { unmount } = render(<InviteConfirmPage invite={invite} email="Mia@acme.test" {...act} />);
  expect(screen.getByText(/You are signed in as Mia@acme.test. You will join as a member/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(act.notNow).toHaveBeenCalled();
  expect(act.join).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Join Acme" }));
  expect(act.join).toHaveBeenCalledTimes(1);
  unmount();
  render(<InviteConfirmPage invite={invite} email="eve@acme.test" {...act} />);
  expect(screen.getByText(/The invite is for mia@acme.test/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Join Acme" })).toBeNull();
});
