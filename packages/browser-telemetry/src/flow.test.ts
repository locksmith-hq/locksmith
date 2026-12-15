import { describe, expect, it } from "vitest";
import { flowOf, withFlow } from "./flow";

describe("withFlow", () => {
  it("marks a thrown error with its flow and passes it on", () => {
    const boom = new Error("boom");
    expect(() =>
      withFlow("secret.read", () => {
        throw boom;
      }),
    ).toThrow(boom);
    expect(flowOf(boom)).toBe("secret.read");
  });

  it("marks a rejected promise, and the innermost flow wins", async () => {
    const boom = new Error("late");
    await expect(withFlow("share.create", () => withFlow("secret.read", () => Promise.reject(boom)))).rejects.toBe(
      boom,
    );
    expect(flowOf(boom)).toBe("secret.read");
  });

  it("returns results unchanged and leaves other errors unmarked", async () => {
    expect(withFlow("a", () => 3)).toBe(3);
    await expect(withFlow("a", async () => "ok")).resolves.toBe("ok");
    expect(flowOf(new Error("x"))).toBeUndefined();
    expect(flowOf("text")).toBeUndefined();
  });
});
