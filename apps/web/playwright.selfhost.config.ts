// Browser end-to-end test of the self-hosted bundle (infra/docker/compose.yaml) as a user meets it: the console and
// sign-in come from the running containers, nothing from a dev server. scripts/bundle-smoke.sh --e2e starts the bundle
// and runs this with SELFHOST_URL and SETUP_LINK set.
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "e2e-selfhost",
  workers: 1,
  retries: 0,
  forbidOnly: Boolean(process.env.CI),
  reporter: process.env.CI
    ? [["list"], ["html", { open: "never", outputFolder: "playwright-report-selfhost" }]]
    : "list",
  timeout: 120_000,
  expect: { timeout: 15_000 },
  use: {
    baseURL: process.env.SELFHOST_URL ?? "http://localhost:8080",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
