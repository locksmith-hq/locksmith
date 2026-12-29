import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { mockApp, tell } from "../app-mock";
import { useRead, type Topic } from "./read";

/** Each read that was begun, to be answered by the test. */
let reads: ((answer: string) => void)[];
const read = () => new Promise<string>((yes) => reads.push(yes));

beforeEach(() => {
  reads = [];
  mockApp(() => undefined);
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

test("news that comes faster than the answers never keeps them from being shown", async () => {
  const { result } = renderHook(() => useRead(read, ["recordings"]));
  for (let i = 0; i < 3; i++) await tell("live", ["recordings"]);
  expect(reads).toHaveLength(1);
  await act(async () => reads[0]!("first"));
  expect(result.current.data).toBe("first");
  // What came meanwhile is one more read.
  expect(reads).toHaveLength(2);
  await act(async () => reads[1]!("second"));
  expect(result.current.data).toBe("second");
  expect(reads).toHaveLength(2);
});

test("other topics are listened to from then on, without reading again for it", async () => {
  const { rerender } = renderHook(({ topics }: { topics: Topic[] }) => useRead(read, topics), {
    initialProps: { topics: ["recordings_sent"] },
  });
  await act(async () => reads[0]!("a"));
  rerender({ topics: ["recordings"] });
  await tell("live", ["recordings_sent"]);
  expect(reads).toHaveLength(1);
  await tell("live", ["recordings"]);
  await waitFor(() => expect(reads).toHaveLength(2));
});
