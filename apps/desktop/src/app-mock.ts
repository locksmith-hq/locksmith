// The Rust side of the app, for tests of the window.
import { act, waitFor } from "@testing-library/react";
import { emit } from "@tauri-apps/api/event";
import { mockIPC } from "@tauri-apps/api/mocks";
import { expect } from "vitest";
import { forget } from "./lib/bridge";

type Invoke = (command: string, args?: unknown, options?: unknown) => Promise<unknown>;

/** The events the window has listened to since the last `mockApp`. */
let heard: Set<string>;

/** `answer` answers every command but the event ones, which work as in the app. */
export function mockApp(answer: Parameters<typeof mockIPC>[0]) {
  mockIPC(answer, { shouldMockEvents: true });
  forget();
  const now = new Set<string>();
  heard = now;
  const tauri = (window as unknown as { __TAURI_INTERNALS__: { invoke: Invoke } }).__TAURI_INTERNALS__;
  const invoke = tauri.invoke;
  tauri.invoke = async (command, args, options) => {
    const result = await invoke(command, args, options);
    if (command === "plugin:event|listen") now.add((args as { event: string }).event);
    return result;
  };
}

/**
 * An event from Rust. Waits until the window listens to it: React runs effects a moment after the page shows, so an
 * event sent as soon as a test sees the page can be lost.
 */
export async function tell(event: string, payload?: unknown) {
  await waitFor(() => expect([...heard]).toContain(event));
  await act(() => emit(event, payload));
}
