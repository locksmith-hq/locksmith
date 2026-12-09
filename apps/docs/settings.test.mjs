import assert from "node:assert/strict";
import { test } from "node:test";

import { absoluteLinks, mdPath, settingsMarkdown, settingsPage, slug } from "./build.mjs";
import { check } from "./settings-check.mjs";
import { notForSelfHosting, settings } from "./settings.mjs";

test("the settings reference matches the code", () => {
  assert.deepEqual(check(), []);
});

test("a documented name no service reads is caught", () => {
  const rows = [...settings, { name: "LOCKSMITH_NO_SUCH_SETTING", group: "server", default: "x", meaning: "x" }];
  assert.ok(check({ rows }).some((p) => p.startsWith("LOCKSMITH_NO_SUCH_SETTING ")));
});

test("a variable the code reads but the reference leaves out is caught", () => {
  const rows = settings.filter((s) => s.name !== "SMTP_HOST");
  assert.ok(check({ rows }).some((p) => p.startsWith("SMTP_HOST is read by a service")));
  const excluded = { ...notForSelfHosting };
  delete excluded.LOCKSMITH_DEV_AUTH;
  assert.ok(check({ excluded }).some((p) => p.startsWith("LOCKSMITH_DEV_AUTH is read by a service")));
});

test("the generated page lists every setting", () => {
  const page = settingsMarkdown();
  for (const s of settings) assert.ok(page.includes(`\`${s.name}\``), s.name);
});

test("anchors match the ones GitHub makes", () => {
  assert.equal(slug("Email (optional)"), "email-optional");
  assert.equal(slug("Compose file (.env)"), "compose-file-env");
});

test("the committed Settings reference is up to date", async () => {
  const { readFileSync } = await import("node:fs");
  const page = readFileSync(new URL("content/self-hosting/settings.md", import.meta.url), "utf8");
  assert.equal(settingsPage(page), page, "run npm run gen -w @locksmith/docs");
});

test("Markdown copies link to the other copies by absolute URL", () => {
  const url = (p) => `https://docs.example${p}`;
  const body =
    "See [Backup](backup.md#restore) and [Intro](../get-started/introduction.md).\n\n```md\n[x](keep.md)\n```\n[web](https://a.b/c.md)";
  const out = absoluteLinks(body, "self-hosting/index.md", url);
  assert.match(out, /\(https:\/\/docs\.example\/self-hosting\/backup\.md#restore\)/);
  assert.match(out, /\(https:\/\/docs\.example\/get-started\/introduction\.md\)/);
  assert.match(out, /\[x\]\(keep\.md\)/);
  assert.match(out, /\(https:\/\/a\.b\/c\.md\)/);
  assert.equal(
    absoluteLinks("[Overview](../self-hosting/index.md)", "get-started/introduction.md", url),
    "[Overview](https://docs.example/self-hosting.md)",
  );
  assert.equal(mdPath("/"), "/index.md");
});
