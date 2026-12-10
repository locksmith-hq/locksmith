import { describe, expect, it } from "vitest";
import { detectFormat, parseDotenv, parseSecrets, planImport, secretName } from "./importSecretsParse";

describe("parseDotenv", () => {
  it("reads plain, exported, quoted and commented lines", () => {
    const { entries, problems } = parseDotenv(
      [
        "# a comment",
        "",
        "PLAIN=abc",
        "export EXPORTED=1",
        "SPACED = with spaces   # trailing comment",
        'DOUBLE="line1\\nline2 \\"q\\""',
        "SINGLE='keep \\n # as is'",
        "HASH=a#b",
        "EMPTY=",
        'MULTI="first',
        'second"',
        "not a pair",
      ].join("\n"),
    );
    expect(entries.map((e) => [e.source, e.value])).toEqual([
      ["PLAIN", "abc"],
      ["EXPORTED", "1"],
      ["SPACED", "with spaces"],
      ["DOUBLE", 'line1\nline2 "q"'],
      ["SINGLE", "keep \\n # as is"],
      ["HASH", "a#b"],
      ["EMPTY", ""],
      ["MULTI", "first\nsecond"],
    ]);
    expect(problems).toEqual(["Line 12 is not KEY=value, so it was skipped."]);
  });

  it("goes on after an unclosed quote", () => {
    const { entries, problems } = parseDotenv('A=1\nB="never closed\nC=3\nD=4');
    expect(entries.map((e) => e.source)).toEqual(["A", "C", "D"]);
    expect(problems).toEqual(["B (line 2) has no closing quote, so it was skipped."]);
  });

  it("reports an unclosed quote by name and line, never the value", () => {
    const { entries, problems } = parseDotenv('A=1\nB="never closed s3cr3t');
    expect(entries.map((e) => e.source)).toEqual(["A"]);
    expect(problems).toEqual(["B (line 2) has no closing quote, so it was skipped."]);
    expect(problems.join()).not.toContain("s3cr3t");
  });

  it("handles Windows line ends and a byte order mark", () => {
    expect(parseDotenv("﻿A=1\r\nB=2\r\n").entries.map((e) => e.value)).toEqual(["1", "2"]);
  });
});

describe("JSON and YAML", () => {
  it("reads a flat object and keeps nested values as JSON text", () => {
    const p = parseSecrets('{"A":"x","N":5,"B":true,"O":{"k":1},"Z":null}');
    expect(p.format).toBe("json");
    expect(p.entries.map((e) => [e.source, e.value])).toEqual([
      ["A", "x"],
      ["N", "5"],
      ["B", "true"],
      ["O", '{"k":"1"}'],
    ]);
    expect(p.problems).toEqual(["Z has no value, so it was skipped."]);
  });

  it("reads YAML", () => {
    const p = parseSecrets("DB_URL: postgres://x\nPORT: 5432\nMULTI: |\n  a\n  b\n", "secrets.yaml");
    expect(p.format).toBe("yaml");
    expect(p.entries.map((e) => [e.source, e.value])).toEqual([
      ["DB_URL", "postgres://x"],
      ["PORT", "5432"],
      ["MULTI", "a\nb\n"],
    ]);
  });

  it("keeps numbers exactly as written", () => {
    const y = parseSecrets("ACCOUNT_ID: 012345678901\nVERSION: 1.10\nMASK: 0x1F\nPIN: 1e3\nON: yes\n", "s.yaml");
    expect(y.entries.map((e) => e.value)).toEqual(["012345678901", "1.10", "0x1F", "1e3", "yes"]);
    const j = parseSecrets('{"ID": 12345678901234567890, "V": 1.10}');
    expect(j.entries.map((e) => e.value)).toEqual(["12345678901234567890", "1.10"]);
  });

  it("says so when the text is not valid, without echoing it", () => {
    expect(parseSecrets("{nope s3cr3t").problems).toEqual(["This is not valid JSON."]);
    expect(parseSecrets("[1,2]").problems).toEqual(["The file must hold an object of names to values."]);
  });
});

describe("detectFormat", () => {
  it("uses the file name first, then the text", () => {
    expect(detectFormat("A: 1", ".env.production")).toBe("env");
    expect(detectFormat("A=1", "x.yml")).toBe("yaml");
    expect(detectFormat("  {")).toBe("json");
    expect(detectFormat("# c\nA: 1")).toBe("yaml");
    expect(detectFormat("export A=1")).toBe("env");
  });
});

describe("planImport", () => {
  it("names, flags existing, empty and repeated entries", () => {
    const entries = parseDotenv("api-key=1\nEXISTING=2\nEMPTY=\nDUP=old\nDUP=new").entries;
    const rows = planImport(entries, new Set(["EXISTING"]));
    expect(rows.map((r) => [r.name, r.status, r.renamedFrom])).toEqual([
      ["API_KEY", "new", "api-key"],
      ["EXISTING", "exists", undefined],
      ["EMPTY", "empty", undefined],
      ["DUP", "duplicate", undefined],
      ["DUP", "new", undefined],
    ]);
    expect(secretName(" a.b ")).toBe("A_B");
  });
});
