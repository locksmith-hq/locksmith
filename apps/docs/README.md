# Docs site

The public docs at docs.withlocksmith.com: a Vite + React static site built from `content/` with the design system kit, prerendered at build time (`build.mjs`).

Run it with `just dev docs`, test it with `just e2e-docs`.

## For agents

Next to the HTML pages the build writes what AI agents read (`lib/agents.mjs`):

- a Markdown copy of every page (`/a/b.md`, linked from the page's head as `rel="alternate"`), with front matter that
  gives its plans (`plans`), where it runs (`runs`), its status, the docs version and its addresses;
- `llms.txt` (the index, with the rules for agents) and `llms-full.txt` (every page in one file);
- `docs-index.json`, every page split at its headings, for the docs MCP server to search and read.

A page that names no `plans` or `runs` is on every plan and runs everywhere; name them when that is not so.
`context7.json` at the repository root points Context7 at `content/` and carries the same rules (a test keeps them equal).

## Hosting

Cloudflare serves `dist/` as Workers static assets (`wrangler.jsonc`, headers in `public/_headers`, the 404 page for unknown paths). Cloudflare Workers Builds builds `main` from the repository root and deploys it; the repository holds no Cloudflare or cloud token.

The Workers Builds settings of the `locksmith-docs` Worker (the Cloudflare dashboard holds them, so change them there and here together):

| Setting | Value |
|---|---|
| Branch | `main`, root directory `/`, no preview builds |
| Build command | `npm ci --no-audit --no-fund && npx turbo run build --filter='@locksmith/docs^...' && DOCS_BASE=/ npm run build -w @locksmith/docs` |
| Deploy command | `npx --yes wrangler@4.174.0 deploy -c apps/docs/wrangler.jsonc` (wrangler pinned; bump it on purpose) |
| Build variables | `DOCS_SITE_URL=https://docs.withlocksmith.com`, `VITE_WAITLIST_URL` (the prod waiting list URL), `NODE_VERSION=24` |
| Watch paths | `apps/docs/*`, `design-system/*`, `packages/*`, `package.json`, `package-lock.json`, `turbo.json` |

The build runs in two steps on purpose: turbo passes only declared environment variables to its tasks, so `DOCS_SITE_URL` would not reach the docs build if turbo ran it. Turbo builds the docs' dependencies, then npm builds the docs with the variables in place.

A build starts when such a path changes on `main`. It does not wait for this repository's CI after the merge: `main` only takes PRs whose required checks passed, so what deploys is already tested.
