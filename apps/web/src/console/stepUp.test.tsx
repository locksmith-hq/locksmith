import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { type CodeApi, STEP_UP } from "./EmailCode";
import { StepUpDialog, withFreshCode } from "./stepUp";

const status = { proven: false, ask_every_sign_in: false, email_hint: "a…@example.com", can_send: true };
const api = (): CodeApi => ({
  status: vi.fn(async () => status),
  send: vi.fn(async () => status),
  verify: vi.fn(async () => ({ ...status, proven: true })),
});
const refusal = () => Object.assign(new Error("a recent code is needed"), { problem: { type: STEP_UP } });
/** Refused until a code was entered. */
const guarded = (codes: CodeApi) =>
  vi.fn(async () => {
    if (!vi.mocked(codes.verify).mock.calls.length) throw refusal();
    return "saved";
  });

test("a change that wants a fresh code asks once and is made again", async () => {
  const codes = api();
  render(<StepUpDialog api={codes} />);
  const [one, two] = [guarded(codes), guarded(codes)];
  const both = Promise.all([withFreshCode(one), withFreshCode(two)]);
  fireEvent.change(await screen.findByLabelText("Code"), { target: { value: "123456" } });
  expect(await both).toEqual(["saved", "saved"]);
  expect(codes.verify).toHaveBeenCalledTimes(1);
  expect(one).toHaveBeenCalledTimes(2);
  await waitFor(() => expect(screen.queryByLabelText("Code")).toBeNull());
});

test("closing the dialog leaves the change unmade and says why", async () => {
  const codes = api();
  render(<StepUpDialog api={codes} />);
  const change = guarded(codes);
  const made = withFreshCode(change).catch((e: Error) => e.message);
  await screen.findByLabelText("Code");
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(await made).toMatch(/none was entered/);
  expect(change).toHaveBeenCalledTimes(1);
});

test("any other refusal, and one with no dialog to answer it, goes to the caller", async () => {
  await expect(withFreshCode(() => Promise.reject(refusal()))).rejects.toThrow("a recent code is needed");
  const codes = api();
  render(<StepUpDialog api={codes} />);
  await expect(withFreshCode(() => Promise.reject(new Error("no")))).rejects.toThrow("no");
  expect(codes.status).not.toHaveBeenCalled();
});
