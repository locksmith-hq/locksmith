import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { useOAuthPopup } from "./oauth-popup";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const opens = () => {
  const popup = { closed: false, close: vi.fn(), location: { href: "" } };
  vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  return popup;
};
const started = { id: "f_1", start_url: "https://gateway.example/start", binding: "b" };

test("a page with sign-ins of its own reads them itself", async () => {
  const popup = opens();
  const read = vi.fn(async () => ({ status: "done" as const, reason: null, channel: "#ops" }));
  const done = vi.fn();
  const { result } = renderHook(() => useOAuthPopup(done, read));
  act(() => result.current.begin(async () => started));
  expect(result.current.state.at).toBe("waiting");
  await waitFor(() => expect(result.current.state.at).toBe("done"), { timeout: 6000 });
  expect(read).toHaveBeenCalledWith("f_1");
  expect(done).toHaveBeenCalledWith(expect.objectContaining({ channel: "#ops" }));
  expect(popup.location.href).toBe(started.start_url);
  expect(popup.close).toHaveBeenCalled();
}, 10_000);

test("a sign-in that could not start says why and closes the window", async () => {
  const popup = opens();
  const { result } = renderHook(() => useOAuthPopup());
  act(() =>
    result.current.begin(async () => {
      throw new Error("Only owners and admins may connect.");
    }),
  );
  await waitFor(() =>
    expect(result.current.state).toEqual({ at: "failed", why: "Only owners and admins may connect." }),
  );
  expect(popup.close).toHaveBeenCalled();
});

test("a browser that blocks the window is said", async () => {
  vi.spyOn(window, "open").mockReturnValue(null);
  const { result } = renderHook(() => useOAuthPopup());
  act(() => result.current.begin(async () => started));
  await waitFor(() => expect(result.current.state).toMatchObject({ at: "failed" }));
  expect(result.current.state).toMatchObject({ why: expect.stringMatching(/pop-ups/) });
});
