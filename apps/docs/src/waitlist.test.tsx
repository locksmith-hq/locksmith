import { describe, expect, it, vi } from "vitest";
import { join } from "./waitlist";

const URL = "https://list.example/";
const answer = (status: number, body = "{}") =>
  vi.fn(async () => new Response(body, { status })) as unknown as typeof fetch;

describe("join", () => {
  it("posts the trimmed email from the docs and says whether to check the inbox", async () => {
    const send = answer(200, JSON.stringify({ ok: true, confirm: true }));
    expect(await join("  dana@example.com ", "", URL, send)).toBe("check");
    expect(send).toHaveBeenCalledWith(
      URL,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ email: "dana@example.com", source: "docs" }) }),
    );
    expect(await join("dana@example.com", "", URL, answer(200, '{"ok":true}'))).toBe("joined");
  });

  it("sends nothing for a bad address or a filled trap", async () => {
    const send = answer(200);
    expect(await join("nope", "", URL, send)).toBe("invalid");
    expect(await join("dana@example.com", "bot", URL, send)).toBe("joined");
    expect(send).not.toHaveBeenCalled();
  });

  it("names what went wrong", async () => {
    expect(await join("dana@example.com", "", URL, answer(400))).toBe("invalid");
    expect(await join("dana@example.com", "", URL, answer(429))).toBe("busy");
    expect(await join("dana@example.com", "", URL, answer(503))).toBe("failed");
  });
});
