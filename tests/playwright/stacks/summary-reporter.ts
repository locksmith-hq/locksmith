// A short report for a reader who pays by the line (an agent, or a phone): one line of totals per project, then one
// line per failure. Used when E2E_SUMMARY=1. The same text lands in target/e2e-dev/summary.md, the full errors in
// target/e2e-dev/failures.md, and traces and screenshots where they always do (test-results/).
import { mkdirSync, writeFileSync } from "node:fs";
import type { FullConfig, FullResult, Reporter, Suite, TestCase } from "@playwright/test/reporter";

const out = new URL("../../../target/e2e-dev/", import.meta.url).pathname;
const one = Boolean(process.env.E2E_LOOK || process.env.E2E_EXPLORE);
// oxlint-disable-next-line no-control-regex -- strips the terminal colours of Playwright's messages.
const plain = (s: string) => s.replace(/\u001b\[[0-9;]*m/g, "");

export default class SummaryReporter implements Reporter {
  private suite?: Suite;

  onBegin(_config: FullConfig, suite: Suite) {
    this.suite = suite;
  }

  /** What a `--look` says is its result; other tests print nothing a reader needs. */
  onStdOut(chunk: string | Buffer) {
    if (one) process.stdout.write(chunk);
  }

  onEnd(result: FullResult) {
    const tests = this.suite?.allTests() ?? [];
    const project = (t: TestCase) => t.parent.project()?.name ?? "";
    const lines: string[] = [];
    for (const name of new Set(tests.map(project))) {
      const own = tests.filter((t) => project(t) === name);
      const count = (o: string) => own.filter((t) => t.outcome() === o).length;
      const seconds = own.reduce((ms, t) => ms + t.results.reduce((a, r) => a + r.duration, 0), 0) / 1000;
      const skipped = count("skipped") ? `, ${count("skipped")} skipped` : "";
      lines.push(
        `${name}: ${count("expected")} passed, ${count("unexpected")} failed${skipped} (${seconds.toFixed(0)} s of test time)`,
      );
    }
    const full: string[] = [];
    for (const t of tests.filter((x) => x.outcome() === "unexpected")) {
      const at = `${t.location.file.split("/tests/playwright/")[1]}:${t.location.line}`;
      const errors = t.results.at(-1)?.errors ?? [];
      lines.push(`FAIL ${at} ${t.title}`);
      full.push(`## ${at} ${t.title}\n`, ...errors.map((e) => `${plain(e.message ?? e.value ?? "")}\n`));
      // A walk collects one soft failure per finding: show each, by its first line.
      const first = errors.map((e) => {
        const text = plain(e.message ?? e.value ?? "");
        const head = (text.split("\n")[0] ?? "").replace(/^Error: /, "");
        // "Timeout exceeded" alone says nothing: add what was waited for.
        const waited = /(?:waiting for|Locator:) *(.+)/.exec(text)?.[1];
        return `${head}${waited ? ` (${waited})` : ""}`.slice(0, 260);
      });
      const all = [...new Set(first)];
      // "Test timeout" next to the call that timed out adds nothing.
      const shown = all.length > 1 ? all.filter((e) => !e.startsWith("Test timeout of")) : all;
      for (const e of shown.slice(0, 15)) lines.push(`  - ${e}`);
      if (shown.length > 15) lines.push(`  - and ${shown.length - 15} more in target/e2e-dev/failures.md`);
    }
    if (one && result.status === "passed") return;
    lines.push(`${result.status} in ${(result.duration / 1000).toFixed(0)} s`);
    mkdirSync(out, { recursive: true });
    writeFileSync(`${out}summary.md`, `${lines.join("\n")}\n`);
    writeFileSync(`${out}failures.md`, `${full.join("\n")}\n`);
    console.log(lines.join("\n"));
  }

  printsToStdio() {
    return true;
  }
}
