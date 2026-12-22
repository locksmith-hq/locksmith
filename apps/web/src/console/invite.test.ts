import { afterEach, expect, test, vi } from "vitest";
import { previewInvite } from "./invite";

afterEach(() => vi.unstubAllGlobals());
const answer = (r: () => Response) => vi.stubGlobal("fetch", async () => r());

test("an invite that could not be read is told apart from one that is gone", async () => {
  answer(() => Response.json({ email: "bob@real.example", workspace: "Team", role: "member" }));
  expect(await previewInvite("", "t")).toEqual({
    email: "bob@real.example",
    workspace: "Team",
    role: "member",
    ssoOnly: false,
  });
  answer(() => new Response(null, { status: 404 }));
  expect(await previewInvite("", "t")).toBe("gone");
  for (const status of [429, 500, 503]) {
    answer(() => new Response(null, { status }));
    expect(await previewInvite("", "t")).toBe("failed");
  }
  answer(() => {
    throw new TypeError("offline");
  });
  expect(await previewInvite("", "t")).toBe("failed");
});
