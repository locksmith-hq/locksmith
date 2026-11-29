// Paths with no scenario yet, each with the reason it is excluded. A scenario file that covers a
// path must delete its row here: the coverage test fails on a row that is already covered.
const OAUTH_NEST_ONLY =
  "Nest-only route (no Rust twin to compare); covered by apps/api vitest on real Postgres (c1 6.4)";
const NEST_ONLY =
  "Nest-only read (T6): the Rust service has no such route to compare; covered by apps/api members.test.ts";
export const EXCLUDED: Record<string, string> = {
  "GET /v1/orgs": NEST_ONLY,
  "GET /v1/orgs/current/members": NEST_ONLY,
  "GET /v1/oauth/connections": OAUTH_NEST_ONLY,
  "GET /v1/oauth/providers": OAUTH_NEST_ONLY,
  "GET /v1/oauth/connection-grants": OAUTH_NEST_ONLY,
  "POST /v1/oauth/connection-grants": OAUTH_NEST_ONLY,
  "DELETE /v1/oauth/connection-grants/{id}": OAUTH_NEST_ONLY,
};
