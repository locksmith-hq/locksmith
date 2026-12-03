import { describe, expect, it, vi } from "vitest";
import { join, validEmail } from "./waitlist";

const ok = () => vi.fn(async () => new Response("{}", { status: 200 }));

describe("the waiting list", () => {
  it("refuses a bad address without sending", async () => {
    const send = ok();
    expect(await join("not-an-email", "", "https://list.example", send)).toBe("invalid");
    expect(send).not.toHaveBeenCalled();
    expect(validEmail("a@b.co")).toBe(true);
  });

  it("posts the trimmed address once, with this page as the source", async () => {
    const send = ok();
    expect(await join("  dev@example.com ", "", "https://list.example", send)).toBe("joined");
    expect(send).toHaveBeenCalledTimes(1);
    const [url, init] = send.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://list.example");
    expect(JSON.parse(init.body as string)).toEqual({ email: "dev@example.com", source: "site-v2" });
  });

  it("says the list is not connected when no endpoint is built in", async () => {
    const send = ok();
    expect(await join("dev@example.com", "", undefined, send)).toBe("closed");
    expect(send).not.toHaveBeenCalled();
  });

  it("sends nothing when the hidden field is filled", async () => {
    const send = ok();
    expect(await join("dev@example.com", "bot", "https://list.example", send)).toBe("joined");
    expect(send).not.toHaveBeenCalled();
  });

  it("maps the endpoint's answers", async () => {
    const answer = (status: number) => vi.fn(async () => new Response("{}", { status }));
    expect(await join("dev@example.com", "", "https://list.example", answer(400))).toBe("invalid");
    expect(await join("dev@example.com", "", "https://list.example", answer(429))).toBe("busy");
    expect(await join("dev@example.com", "", "https://list.example", answer(500))).toBe("failed");
    const down = vi.fn(async () => {
      throw new Error("offline");
    });
    expect(await join("dev@example.com", "", "https://list.example", down)).toBe("failed");
  });
});
