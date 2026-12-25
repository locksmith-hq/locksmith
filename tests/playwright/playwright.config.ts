// Every Playwright end-to-end test in the repository, one project per platform (ui/<platform>) and per backend
// service (backend/<service>). Each project names the stack it runs against; E2E_STACK (default `dev`) picks the
// stack, and only its projects run. See README.md for where a new test goes.
import { defineConfig, devices, type PlaywrightTestConfig, type Project } from "@playwright/test";
import { currentStack, DEV, DOCS, SAMPLE, devSealVerifyingKey, SELFHOST, type Stack } from "./stacks";
import { TARGET } from "./stacks/target";

type E2EProject = Project & { name: string; stack: Stack };

const projects: E2EProject[] = [
  // UI: one project per platform.
  // A Keycloak user for each worker of the console projects (stacks/dev.setup.ts); the backend projects skip it.
  { name: "dev-users", stack: "dev", testDir: "stacks", testMatch: "dev.setup.ts" },
  {
    name: "web",
    stack: "dev",
    testDir: "ui/web",
    dependencies: ["dev-users"],
    use: { ...devices["Desktop Chrome"], baseURL: DEV.console },
  },
  {
    name: "mobile",
    stack: "dev",
    testDir: "ui/mobile",
    dependencies: ["dev-users"],
    use: { ...devices["Pixel 7"], baseURL: DEV.console },
  },
  { name: "desktop", stack: "desktop", testDir: "ui/desktop", use: { ...devices["Desktop Chrome"] } },
  {
    name: "selfhost",
    stack: "selfhost",
    testDir: "ui/selfhost",
    use: { ...devices["Desktop Chrome"], baseURL: SELFHOST.url },
  },
  // The bundle upgraded from the previous release: `upgrade-before` runs on the old images, `upgrade-after` on the
  // new ones (scripts/upgrade-smoke.sh runs each with --project). No traces: they would hold the secret's value.
  {
    name: "upgrade-before",
    stack: "upgrade",
    testDir: "ui/upgrade",
    testMatch: "before.spec.ts",
    use: { ...devices["Desktop Chrome"], baseURL: SELFHOST.url, trace: "off" },
  },
  {
    name: "upgrade-after",
    stack: "upgrade",
    testDir: "ui/upgrade",
    testMatch: "after.spec.ts",
    use: { ...devices["Desktop Chrome"], baseURL: SELFHOST.url, trace: "off", screenshot: "off" },
  },
  // The docs site: static pages, on a desktop and a phone screen.
  { name: "docs", stack: "docs", testDir: "ui/docs", use: { ...devices["Desktop Chrome"], baseURL: DOCS.url } },
  // The console's form modals on sample data, on the smallest laptop screen (AGENTS.md: nobody scrolls to fill a form).
  {
    name: "forms",
    stack: "sample",
    testDir: "ui/forms",
    use: {
      ...devices["Desktop Chrome"],
      viewport: { width: 1280, height: 720 },
      baseURL: SAMPLE.url,
      // A cold CI runner builds each page on its first visit.
      actionTimeout: process.env.CI ? 20_000 : 5_000,
    },
  },
  // Every email the API sends, rendered here: no server and nothing to bring up.
  { name: "emails", stack: "emails", testDir: "ui/emails", use: { ...devices["Desktop Chrome"] } },
  // The product review (.claude/skills/run-e2e): a walk of every console page and checks of weak spots. A failure is a
  // finding to report, not a regression, so it runs only when asked for (`just e2e review`), never with the suites.
  ...(process.env.E2E_REVIEW
    ? [
        {
          name: "review",
          stack: "dev" as const,
          testDir: "ui/review",
          // `--look` and `--explore` run their one test and nothing else.
          testMatch:
            process.env.E2E_LOOK || process.env.E2E_EXPLORE ? "look.spec.ts" : /(pages|flows|setups)\.spec\.ts/,
          timeout: 120_000,
          ...(TARGET.shared ? { grepInvert: /@new-user/ } : {}),
          use: { ...devices["Desktop Chrome"], baseURL: TARGET.console, trace: "off" as const },
        },
      ]
    : []),
  // Backend: requests across the services, no browser.
  {
    name: "api",
    stack: "dev",
    testDir: "backend/api",
    // Of these, a self-hosted install can check who reaches what: the rest takes the dev-only sign-in.
    ...(TARGET.name === "onprem" ? { testMatch: "access.spec.ts", grepInvert: /@new-user/ } : {}),
    use: { baseURL: TARGET.name === "onprem" ? TARGET.api : DEV.api },
  },
  // Agents on gateways the fixtures start (fixtures/agents.ts). No traces: requests carry agent tokens and credentials.
  { name: "gateway", stack: "dev", testDir: "backend/gateway", timeout: 90_000, use: { trace: "off" } },
  // The console's code for each agent framework, with the framework's newest release, and the official MCP conformance
  // tests. They install packages from the internet and change with other people's releases, so they run nightly and when
  // asked for (E2E_FRAMEWORKS=1), never on a merge.
  ...(process.env.E2E_FRAMEWORKS
    ? [
        {
          name: "frameworks",
          stack: "dev" as const,
          testDir: "backend/frameworks",
          timeout: 300_000,
          use: { trace: "off" as const },
        },
      ]
    : []),
];

/** What differs between stacks: how many workers, how long a test may take, and what Playwright starts itself. */
const perStack: Record<Stack, Partial<PlaywrightTestConfig>> = {
  dev: {
    // Each worker signs in as its own seeded user (stacks/dev.setup.ts), so tests share no workspace.
    fullyParallel: true,
    workers: Number(process.env.E2E_WORKERS) || 4,
    timeout: 60_000,
    expect: { timeout: 10_000 },
    webServer: {
      // CI serves the console as users get it, built (`vite preview` keeps the dev server's proxies). The dev server
      // transforms the console's modules on first request, which on a cold runner took longer than a test waits for
      // the console to open. Locally the dev server is reused, so a change shows without a build.
      command: process.env.CI
        ? "npx vite build --logLevel warn && npx vite preview --host localhost --port 5173 --strictPort"
        : "npx vite --host localhost",
      cwd: "../../apps/web",
      url: DEV.console,
      reuseExistingServer: !process.env.CI,
      timeout: 300_000,
      env: {
        VITE_API_URL: "/",
        VITE_GATEWAY_URL: DEV.gateway,
        VITE_OIDC_ISSUER: DEV.issuer,
        VITE_OIDC_CLIENT_ID: "locksmith-web",
        VITE_SEAL_VERIFYING_KEY: process.env.VITE_SEAL_VERIFYING_KEY ?? devSealVerifyingKey(),
        API_PROXY: process.env.API_PROXY ?? DEV.api,
      },
    },
  },
  // One install, start to finish: one worker.
  selfhost: { workers: 1, timeout: 120_000, expect: { timeout: 15_000 } },
  upgrade: { workers: 1, timeout: 120_000, expect: { timeout: 15_000 } },
  desktop: { workers: 1, timeout: 60_000, expect: { timeout: 10_000 } },
  // The built site served as a static host serves it (404.html for a missing page).
  docs: {
    fullyParallel: true,
    timeout: 30_000,
    expect: { timeout: 5_000 },
    webServer: {
      command: `node build.mjs && node serve.mjs ${new URL(DOCS.url).port}`,
      cwd: "../../apps/docs",
      url: DOCS.url,
      reuseExistingServer: !process.env.CI,
      timeout: 300_000,
    },
  },
  emails: { fullyParallel: true, timeout: 60_000 },
  // The dev server, since ui/forms also mounts forms of its own, from source.
  sample: {
    fullyParallel: true,
    timeout: 60_000,
    expect: { timeout: 15_000 },
    webServer: {
      command: "npx vite --host localhost --port 5175 --strictPort",
      cwd: "../../apps/web",
      url: SAMPLE.url,
      // An API address would replace the sample data.
      env: { VITE_API_URL: "", VITE_OIDC_ISSUER: "", VITE_OIDC_CLIENT_ID: "" },
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
    },
  },
};

const stack = currentStack();
// The review can also run on an install that is up elsewhere (E2E_ON, stacks/target.ts), and on a self-hosted one so can
// the check of who reaches what. Nothing is started for them, and the one workspace takes one test at a time.
const elsewhere = TARGET.name !== "cloud";
const there = TARGET.name === "onprem" ? ["review", "api"] : ["review"];

export default defineConfig({
  ...(elsewhere ? { workers: 1, expect: { timeout: 15_000 } } : perStack[stack]),
  projects: projects
    .filter((p) => p.stack === stack && (!elsewhere || there.includes(p.name)))
    .map(({ stack: _, ...p }) => p),
  retries: 0,
  forbidOnly: Boolean(process.env.CI),
  outputDir: `test-results/${stack}`,
  reporter: process.env.CI
    ? [["list"], ["html", { open: "never", outputFolder: `playwright-report/${stack}` }]]
    : process.env.E2E_SUMMARY
      ? [["./stacks/summary-reporter.ts"]]
      : "list",
  use: { trace: "retain-on-failure", screenshot: "only-on-failure" },
});
