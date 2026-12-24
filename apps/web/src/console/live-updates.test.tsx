import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { LiveNotice } from "./LiveNotice";
import { IDLE_MS, liveOffered, onLive, startLive, stopLive } from "./live-updates";

/** A server's side of the connection: every stream opened, and what to send on the newest. */
function server(status = 200) {
  const opened: { signal: AbortSignal; send: (...topics: string[]) => void; end: () => void }[] = [];
  const open = async (signal: AbortSignal) => {
    if (status !== 200) return new Response(null, { status });
    let to!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({ start: (c) => void (to = c) });
    signal.addEventListener("abort", () => to.error(new Error("aborted")));
    const send = (...topics: string[]) =>
      to.enqueue(new TextEncoder().encode(`data: ${JSON.stringify({ v: 1, topics })}\n\n`));
    opened.push({ signal, send, end: () => to.close() });
    send();
    return new Response(body);
  };
  return { opened, open: vi.fn(open) };
}

let visible: "visible" | "hidden" = "visible";
const show = (to: typeof visible) => {
  visible = to;
  document.dispatchEvent(new Event("visibilitychange"));
};
const touch = () => document.dispatchEvent(new Event("keydown"));
const after = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

const stops: (() => void)[] = [];
const reader = (topic: Parameters<typeof onLive>[0]) => {
  const read = vi.fn();
  stops.push(onLive(topic, read));
  return read;
};

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visible);
  show("visible");
});
afterEach(() => {
  stopLive();
  for (const s of stops.splice(0)) s();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

test("what is on screen reads once connected, then only when its own topic changes, and at most every 5 seconds", async () => {
  const s = server();
  const [sessions, syncs] = [reader("sessions"), reader("syncs")];
  startLive(s.open);
  await after(1_000);
  expect([sessions.mock.calls.length, syncs.mock.calls.length]).toEqual([1, 1]);

  await after(10_000);
  s.opened[0]!.send("sessions", "a-topic-of-a-newer-server");
  await after(1_000);
  expect([sessions.mock.calls.length, syncs.mock.calls.length]).toEqual([2, 1]);

  for (let i = 0; i < 20; i++) s.opened[0]!.send("sessions");
  await after(3_000);
  expect(sessions).toHaveBeenCalledTimes(2);
  await after(3_000);
  expect(sessions).toHaveBeenCalledTimes(3);
});

test("a page nobody uses reads nothing, and catches up at the next touch", async () => {
  const s = server();
  const sessions = reader("sessions");
  startLive(s.open);
  await after(1_000);
  sessions.mockClear();
  for (let t = 0; t < IDLE_MS; t += 15_000) {
    s.opened[0]!.send(); // what the server sends to keep the line open
    await after(15_000);
  }
  s.opened[0]!.send("sessions");
  await after(30_000);
  expect(sessions).not.toHaveBeenCalled();
  touch();
  await after(1_000);
  expect(sessions).toHaveBeenCalledTimes(1);
});

test("a hidden tab gives its connection up, and connects and reads again when it is shown", async () => {
  const s = server();
  const sessions = reader("sessions");
  startLive(s.open);
  await after(1_000);
  show("hidden");
  await after(5_000);
  show("visible"); // a quick look at another tab changes nothing
  await after(20_000);
  expect(s.opened).toHaveLength(1);

  show("hidden");
  await after(16_000);
  expect(s.opened[0]!.signal.aborted).toBe(true);
  await after(120_000);
  expect(s.opened).toHaveLength(1);
  sessions.mockClear();
  show("visible");
  await after(1_000);
  expect(s.opened).toHaveLength(2);
  expect(sessions).toHaveBeenCalledTimes(1);
});

test("an ended or silent connection is opened again", async () => {
  const s = server();
  startLive(s.open);
  await after(1_000);
  s.opened[0]!.end();
  await after(1_000);
  expect(s.opened).toHaveLength(2);
  await after(47_000);
  expect(s.opened[1]!.signal.aborted).toBe(true);
  expect(s.opened.length).toBeGreaterThanOrEqual(3);
});

test("a blocked connection is tried less and less often, and the user is told", async () => {
  const s = server(502);
  render(<LiveNotice />);
  startLive(s.open);
  await after(10_000);
  expect(screen.queryByRole("button")).toBeNull();
  await after(15_000);
  expect(screen.getByRole("button", { name: "Live updates are off" })).toBeTruthy();
  s.open.mockClear();
  await after(10 * 60_000);
  expect(s.open.mock.calls.length).toBeGreaterThan(8);
  expect(s.open.mock.calls.length).toBeLessThan(25);
  expect(liveOffered()).toBe(true);
});

test("a server that has no stream after all leaves the page to its timers", async () => {
  const s = server(404);
  startLive(s.open);
  expect(liveOffered()).toBe(true);
  await after(0);
  expect(liveOffered()).toBe(false);
  await after(60_000);
  expect(s.open).toHaveBeenCalledTimes(1);
});

test("a stream refused because the sign-in ended has the console look at the user's own access once", async () => {
  const s = server(401);
  const read = vi.fn();
  const stop = onLive("access", read);
  startLive(s.open);
  await after(6_000);
  expect(read).toHaveBeenCalledTimes(1);
  expect(liveOffered()).toBe(false);
  stop();
});
