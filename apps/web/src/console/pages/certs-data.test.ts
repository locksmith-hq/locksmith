import { expect, test } from "vitest";
import { DAY, NOW } from "../kit";
import {
  SAMPLE_AUTHORITIES as A,
  SAMPLE_CERTIFICATES as C,
  algorithmName,
  authorityStatus,
  canIssue,
  canSignIntermediate,
  certStatus,
  chainOf,
  createAuthority,
  csrProblem,
  dnsProblem,
  filterCerts,
  issue,
  pageOf,
  revoke,
  summary,
  tree,
  usePki,
} from "./certs-data";

const iso = (s: number) => new Date(s * 1000).toISOString();

test("a certificate's status follows its dates and revocation", () => {
  const base = C[0]!;
  expect(certStatus({ ...base, revoked_at: null, not_after: iso(NOW + 90 * DAY) })).toBe("Valid");
  expect(certStatus({ ...base, revoked_at: null, not_after: iso(NOW + 5 * DAY) })).toBe("Ends soon");
  expect(certStatus({ ...base, revoked_at: null, not_after: iso(NOW - DAY) })).toBe("Expired");
  expect(
    certStatus({
      ...base,
      revoked_at: iso(NOW - DAY),
      not_after: iso(NOW + 90 * DAY),
    }),
  ).toBe("Revoked");
});

test("authorities: status, the tree and the path to the root", () => {
  expect(A.map((a) => authorityStatus(a))).toContain("Waiting for certificate");
  const rows = tree(A);
  expect(rows).toHaveLength(A.length);
  expect(rows[0]!.depth).toBe(0);
  const staging = A.find((a) => a.id === "ca_staging")!;
  expect(chainOf(A, staging.id).map((a) => a.id)).toEqual(["ca_staging", "ca_prod", "ca_root"]);
  expect(canIssue(A, "ca_prod")).toBe(true);
  expect(canIssue(A, "ca_devices")).toBe(false);
  expect(canIssue(A, "ca_corp")).toBe(false);
  expect(canSignIntermediate(A, "ca_root")).toBe(true);
});

test("filters, search and pages", () => {
  const revoked = filterCerts(C, A, { status: ["Revoked"] });
  expect(revoked.every((c) => certStatus(c) === "Revoked")).toBe(true);
  const mldsa = filterCerts(C, A, { key: ["ML-DSA-65"] });
  expect(mldsa.length).toBeGreaterThan(0);
  expect(mldsa.every((c) => c.key_type === "ml-dsa-65")).toBe(true);
  const one = C[3]!;
  expect(filterCerts(C, A, { q: one.serial }).map((c) => c.id)).toEqual([one.id]);
  const all = filterCerts(C, A, {});
  const ends = all.map((c) => Date.parse(c.not_after));
  expect(ends).toEqual(ends.slice().sort((a, b) => a - b));
  const p = pageOf(all, 99, 20);
  expect(p.page).toBe(p.pages);
  expect(p.from).toBe((p.pages - 1) * 20 + 1);
});

test("the overview's counts add up", () => {
  const s = summary(C, A);
  expect(s.valid + s.soon + s.expired + s.revoked).toBe(C.length);
  expect(s.live).toBe(s.valid + s.soon);
  expect(s.weeks).toHaveLength(13);
  expect(s.keys.reduce((n, k) => n + k.count, 0)).toBe(s.live);
  expect(s.issued30).toBeLessThanOrEqual(C.length);
});

test("input checks", () => {
  expect(dnsProblem("api.acme.example")).toBeUndefined();
  expect(dnsProblem("bad name")).toBeTruthy();
  expect(csrProblem("")).toBeTruthy();
  expect(csrProblem("-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----")).toBeUndefined();
});

test("on sample data, making, issuing and revoking change the rows", async () => {
  const a = await createAuthority({
    name: "Test issuing",
    subject: { common_name: "Test" },
    parent_id: "ca_root",
  });
  expect(usePki.get().authorities.some((x) => x.id === a.id)).toBe(true);
  await expect(createAuthority({ name: "Test issuing", subject: { common_name: "x" } })).rejects.toThrow();
  const csr = "-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----";
  const c = await issue(a.id, {
    csr,
    profile: "server",
    validity_days: 30,
    names: { dns: ["t.acme.example"] },
  });
  expect(certStatus(c)).toBe("Valid");
  const r = await revoke(c.id, "superseded");
  expect(certStatus(r)).toBe("Revoked");
});

test("key names read as people write them", () => {
  expect(algorithmName("ml-dsa-65")).toBe("ML-DSA-65");
  expect(algorithmName("rsa-3072")).toBe("RSA 3072");
  expect(algorithmName("ecdsa-p384")).toBe("ECDSA P-384");
});
