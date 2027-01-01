#!/usr/bin/env node
// Tests which CI jobs (.github/affected.yml) and Rust crates (scripts/affected-crates.py) a pull request runs, with the
// matcher dorny/paths-filter uses: a file counts for a job when it matches every line of the job's filter.
// Run: just affected-check
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, normalize } from "node:path";

process.chdir(join(import.meta.dirname, ".."));
const run = (cmd, args, input) => execFileSync(cmd, args, { encoding: "utf8", input, maxBuffer: 1 << 26 }).trim();

// Exact versions, in a throwaway folder: the hygiene job installs no packages.
const deps = mkdtempSync(join(tmpdir(), "affected-"));
let picomatch, yaml;
try {
  run("npm", [
    "install",
    "--silent",
    "--no-audit",
    "--no-fund",
    "--ignore-scripts",
    "--prefix",
    deps,
    "picomatch@2.3.1",
    "yaml@2.8.1",
  ]);
  const load = createRequire(join(deps, "x.js"));
  picomatch = load("picomatch");
  yaml = load("yaml");
} finally {
  rmSync(deps, { recursive: true, force: true });
}

const rules = Object.entries(yaml.parse(readFileSync(".github/affected.yml", "utf8")))
  .filter(([job]) => !["unread", "web_only"].includes(job))
  .map(([job, lines]) => [job, lines.flat(9).map((l) => picomatch(l, { dot: true }))]);
const jobs = (file) => rules.filter(([, all]) => all.every((m) => m(file))).map(([job]) => job);
const crates = (...files) => run("python3", ["-I", "scripts/affected-crates.py", "--files", ...files]);

let failed = 0;
const same = (what, got, want) => {
  if (String(got) === String(want)) return;
  failed++;
  console.error(`affected-check: ${what}: got "${got}", want "${want}"`);
};

// `windows` is left out: it runs only while WINDOWS_CI is true.
const EXPECTED = {
  // Nothing but the hygiene job.
  "README.md": "",
  "apps/AGENTS.md": "",
  "docs/architecture.html": "",
  "docs/architecture-undrawn.txt": "",
  ".claude/skills/run-e2e/SKILL.md": "",
  ".changeset/a.md": "",
  ".gitleaksignore": "",
  ".github/affected.yml": "",
  ".github/CODEOWNERS": "",
  ".github/workflows/claude-review.yml": "",
  ".github/workflows/release.yml": "",
  "scripts/e2e-dev.sh": "",
  "scripts/dev-presets/agents.preset": "",
  "infra/compose/compose.yaml": "adversarial",
  "infra/helm/locksmith/values.yaml": "image",
  // One side only.
  "apps/web/src/main.tsx": "web",
  "tests/playwright/ui/web/team.spec.ts": "web",
  "knip.json": "web",
  "package-lock.json": "web,image",
  "scripts/web-coverage.ts": "web",
  "Cargo.lock": "rust,adversarial,image,platform",
  "deny.toml": "rust,agent_audit",
  "scripts/coverage.toml": "rust",
  "crates/ls-kms/src/lib.rs": "rust,adversarial",
  "crates/ls-ipc/src/lib.rs": "rust,adversarial,platform",
  "tests/adversarial/run.sh": "adversarial",
  "tests/kit/leak_scan_test.sh": "adversarial",
  "tests/kit/oracle.py": "rust,adversarial",
  "tests/adversarial/gateway/residuals.toml": "rust,adversarial",
  "services/control-plane/openapi.json": "rust,web,adversarial",
  "integrations/claude-gateway/.mcp.json": "rust,web,adversarial",
  "apps/desktop/src/App.tsx": "web,platform",
  "apps/desktop/src-tauri/src/main.rs": "web,desktop,platform",
  "agent-audit/crates/agent-audit-core/src/kinds.rs": "desktop,agent_audit,platform",
  "agent-audit/crates/agent-audit-core/src/names.rs": "desktop,agent_audit,platform",
  "crates/ls-connector/src/lib.rs": "rust,desktop,adversarial",
  "agent-audit/crates/agent-audit-core/src/lib.rs": "agent_audit",
  "agent-audit/README.md": "agent_audit",
  "crates/ls-secret-files/src/lib.rs": "rust,desktop,agent_audit,adversarial",
  // Everything they are part of, and a file nobody has heard of.
  ".github/workflows/ci.yml": "rust,web,desktop,agent_audit",
  justfile: "rust,web,desktop,agent_audit,adversarial",
  "new-folder/file": "rust,web,adversarial",
};
for (const [file, want] of Object.entries(EXPECTED))
  same(
    file,
    jobs(file).filter((j) => j !== "windows"),
    want,
  );

same("crates for a skill", crates(".claude/skills/a/SKILL.md"), "");
same(
  "crates for a skill and a crate",
  crates(".claude/skills/a/SKILL.md", "services/server/src/main.rs"),
  "-p ls-server",
);
same("crates for a Grafana dashboard", crates("infra/observability/dashboards/critical-flows.json"), "");
same("crates for Cargo.lock", crates("Cargo.lock"), "--workspace");
same("crates for an unknown file", crates("new-folder/file"), "--workspace");

// The two lists agree: the files no crate reads are the files the rust jobs are skipped for.
const tracked = run("git", ["ls-files"]).split("\n");
const ignored = new Set(
  run("python3", ["-I", "scripts/affected-crates.py", "--ignored"], tracked.join("\n")).split("\n"),
);
for (const f of tracked)
  same(`${f} (skips the rust jobs, ignored by affected-crates.py)`, !jobs(f).includes("rust"), ignored.has(f));

// A file outside its crate that Rust code compiles in or a test opens still runs that crate's tests: a relative path in
// include_str! or join(), or any string that is the path of a file of this repository.
const files = new Set(tracked);
// Strings that name a file here but are not read from this repository.
const NOT_READ = [/^\.(claude|github)\//]; // agent settings the tests write
const manifests = new Set(tracked.filter((f) => f.endsWith("/Cargo.toml")).map(dirname));
const crateOf = (f) => (manifests.has(f) || f === "." ? f : crateOf(dirname(f)));
const seen = new Map();
for (const rs of tracked.filter((f) => /^(crates|services)\/.*\.rs$/.test(f))) {
  const text = readFileSync(rs, "utf8");
  const found = [
    ...[...text.matchAll(/include_(?:str|bytes)!\(\s*"(\.\.\/[^"]+)"/g)].map((m) => join(dirname(rs), m[1])),
    ...[...text.matchAll(/\.join\(\s*"(\.\.\/\.\.\/[^"]+)"/g)].map((m) => join(crateOf(rs), m[1])),
    ...[...text.matchAll(/"([\w.-]+\/[\w./-]+)"/g)]
      .map((m) => m[1])
      .filter((f) => files.has(f) && !NOT_READ.some((r) => r.test(f))),
  ];
  for (const f of found.map(normalize)) {
    // For a folder, one file of it that some crate reads (its README may be read by none).
    const inside = tracked.find((t) => t === f || (t.startsWith(`${f}/`) && !ignored.has(t)));
    if (!inside || crateOf(dirname(inside)) !== ".") continue;
    const name = /^name = "(.+)"/m.exec(readFileSync(`${crateOf(rs)}/Cargo.toml`, "utf8"))[1];
    if (!seen.has(inside)) seen.set(inside, crates(inside));
    const got = seen.get(inside).split(" ");
    same(
      `${rs} reads ${f}, and its crate is tested when it changes`,
      got.includes(name) || got[0] === "--workspace",
      true,
    );
  }
}

if (failed) process.exit(1);
console.log(`affected-check: ok (${tracked.length} files)`);
