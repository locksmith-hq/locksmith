import { describe, expect, it } from "vitest";
import { append, attempt, GENESIS, verify, type Row } from "./session";

describe("the demo session", () => {
  it("never shows a credential to the agent", () => {
    for (const kind of ["env-file", "environment", "relay", "echo", "unlisted"] as const)
      for (const revoked of [false, true]) {
        const text = attempt(kind, revoked)
          .lines.map((l) => l.text)
          .join("\n");
        expect(text).not.toMatch(/gh[pousr]_|Bearer (?!\[REDACTED)/);
      }
  });

  it("refuses an unlisted host and every call after a revoke", () => {
    expect(attempt("unlisted", false).entries).toEqual([
      { code: "relay.denied", detail: "GET paste.example/upload", verdict: "denied" },
    ]);
    expect(attempt("relay", true).entries[0]?.verdict).toBe("denied");
    expect(attempt("relay", false).entries.map((e) => e.code)).toEqual(["relay.attempt", "relay.outcome"]);
  });

  it("chains the ledger, and a changed record breaks it", async () => {
    let ledger: Row[] = [];
    for (const e of [...attempt("relay", false).entries, ...attempt("unlisted", false).entries])
      ledger = await append(ledger, e);
    expect(ledger.map((r) => r.seq)).toEqual([1, 2, 3]);
    expect(ledger[0]?.prev).toBe(GENESIS);
    expect(ledger[2]?.prev).toBe(ledger[1]?.hash);
    expect(await verify(ledger)).toBe(0);
    const forged = ledger.map((r) => (r.seq === 2 ? { ...r, verdict: "denied" as const } : r));
    expect(await verify(forged)).toBe(2);
  });
});
