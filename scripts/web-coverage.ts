// The coverage gate every web package shares (docs/testing.md): `npm test` fails when the tests run less than 85% of
// the lines of the package's own source. Tests and what only tests use are not counted.
export const coverage = {
  provider: "v8" as const,
  reporter: ["text-summary"],
  include: ["src/**/*.{ts,tsx}"],
  exclude: ["**/*.test.{ts,tsx}", "**/*.d.ts", "src/setup.ts", "src/**/test-*.{ts,tsx}"],
  thresholds: { lines: 85 },
};
