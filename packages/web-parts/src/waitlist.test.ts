import { describe, expect, it, vi } from "vitest";
import { join, validEmail } from "./waitlist";

const answer = (status: number, body = "{}") =>
  vi.fn(async () => new Response(body, { status })) as unknown as typeof fetch;

describe("validEmail", () => {
  it("accepts an address and refuses the rest", () => {
    expect(validEmail("emily@example.com")).toBe(true);
    for (const bad of ["", "emily", "emily@", "emily@example", "emi ly@example.com", `${"a".repeat(250)}@example.com`])
      expect(validEmail(bad)).toBe(false);
  });
});

describe("join", () => {
  it("posts the trimmed email and reports joined", async () => {
    const send = answer(201);
    expect(await join("  emily@example.com ", "site", "", "https://list.example/join", send)).toBe("joined");
    expect(send).toHaveBeenCalledWith(
      "https://list.example/join",
      expect.objectContaining({ method: "POST", body: JSON.stringify({ email: "emily@example.com", source: "site" }) }),
    );
  });

  it("reports check when a confirmation email is on its way", async () => {
    const send = answer(200, JSON.stringify({ ok: true, confirm: true }));
    expect(await join("emily@example.com", "site", "", "https://list.example/join", send)).toBe("check");
    expect(await join("emily@example.com", "site", "", "https://list.example/join", answer(200, "not json"))).toBe(
      "joined",
    );
  });

  it("says which site the form is on", async () => {
    const send = answer(201);
    await join("dana@example.com", "docs", "", "https://list.example/join", send);
    expect(send).toHaveBeenCalledWith(
      "https://list.example/join",
      expect.objectContaining({ body: JSON.stringify({ email: "dana@example.com", source: "docs" }) }),
    );
  });

  it("sends nothing for a bad address, a filled trap or a missing endpoint", async () => {
    const send = answer(201);
    expect(await join("nope", "site", "", "https://list.example/join", send)).toBe("invalid");
    expect(await join("emily@example.com", "site", "bot", "https://list.example/join", send)).toBe("joined");
    expect(await join("emily@example.com", "site", "", "", send)).toBe("closed");
    expect(send).not.toHaveBeenCalled();
  });

  it("names what went wrong", async () => {
    expect(await join("emily@example.com", "site", "", "https://list.example/join", answer(400))).toBe("invalid");
    expect(await join("emily@example.com", "site", "", "https://list.example/join", answer(429))).toBe("busy");
    expect(await join("emily@example.com", "site", "", "https://list.example/join", answer(500))).toBe("failed");
    const down = vi.fn(async () => {
      throw new Error("offline");
    }) as unknown as typeof fetch;
    expect(await join("emily@example.com", "site", "", "https://list.example/join", down)).toBe("failed");
  });
});
