import { expect, test } from "vitest";
import { strangeTo } from "./hosts";

test("a host is called foreign only when it surely is not one of the key's own service", () => {
  for (const [rule, site, is] of [
    ["github-pat", "api.github.com", undefined],
    ["github-pat", "GitHub.com:443", undefined],
    ["github-pat", "api.githubcopilot.com", undefined],
    ["github-pat", "paste.example", "GitHub"],
    // It ends the same, and is somebody else's.
    ["github-pat", "notgithub.com", "GitHub"],
    ["github-pat", "github.com.evil.example", "GitHub"],
    ["aws-access-key", "sts.eu-west-1.amazonaws.com", undefined],
    // Nobody knows whose an address is, nor where a password belongs.
    ["github-pat", "192.0.2.1:443", undefined],
    ["github-pat", "[2001:db8::1]", undefined],
    ["generic-password", "paste.example", undefined],
  ] as const)
    expect([site, strangeTo(rule, site)]).toEqual([site, is]);
});
