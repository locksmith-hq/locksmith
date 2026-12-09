import { describe, expect, it } from "vitest";
import { parseProviders } from "./auth";
import { linkPurpose } from "./SignIn";

describe("sign-in page", () => {
  it("says what a setup or invite link is for", () => {
    expect(linkPurpose("#/setup/abc_123")?.title).toBe("Set up Locksmith");
    expect(linkPurpose("#/invite/abc-123")?.title).toBe("Join a Locksmith workspace");
    expect(linkPurpose("#/home")).toBeUndefined();
  });

  it("offers only the ways to sign in the install names", () => {
    expect(parseProviders("email")).toEqual(["email"]);
    expect(parseProviders("google, nope,email")).toEqual(["google", "email"]);
    expect(parseProviders("")).toBeUndefined();
    expect(parseProviders(undefined)).toBeUndefined();
  });
});
