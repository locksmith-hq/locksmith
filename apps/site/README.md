# Locksmith landing page

One static page that says what Locksmith is (secrets management for people, teams and organizations, built for AI agents), how far along it is, and collects emails for the waiting list. It keeps the brand of the design system (`@locksmith-hq/ui`): its tokens, both fonts, the mark and wordmark, and kit parts such as `RelayPath`, `Timeline`, `LeaseTimer`, `ScopeChip`, `Pill`, `Table`, `Accordion`, `Button` and `Input`. The page opens dark; a visitor can switch to light.

```sh
npm run dev --workspace apps/site     # http://127.0.0.1:5174
npm run build --workspace apps/site   # static files in apps/site/dist
npm test --workspace apps/site
```

## How the page is laid out

- **A list of screens.** The hero is the first screen alone, and every section after it is one screen tall at a desktop size, so a screen never shows the next section's heading. On a phone a section grows with what it holds, two screens at most. Below 1024px the hero is the words and the action, with the top of the dial bleeding off its foot, and the links are in a menu.
- **One pair of edges.** The header, every section and the footer stand on `.wrap` and its twelve columns. A split puts the words on five columns and the picture on seven.
- **The vault dial.** The hero's picture is the Locksmith mark as the face of a combination dial, as large as the screen allows, with one call's terminal and ledger entry in a row under it. It draws its bolts back with each call, and stays open under the pointer and once a visitor has joined.
- **Pictures of the product.** The hero's pieces, the app window and the tables are made from the product's own parts. Their names, ids and times are made up for the picture.
- **No two sections alike.** After the hero: `Leak` sets the same call side by side, `Walkthrough` lists five things people do in Locksmith beside the console page where they do each, `Ways` sets three ways over one stage, chosen with a press, `Secrets` puts the table across the page, `Readers` sets the security model as large type, `Quantum` sets the post-quantum promise beside the Locksmith mark in three orbits, each carrying a post-quantum and a classical particle, `Open` lays the build out as one board, and `Questions` keeps its heading on the left while every answer stays open. `Join` is the last screen: the promise and the form beside the three ways to start: free, on your own servers, or in the cloud. The footer under it holds the logo and the link groups.
- **Motion with a purpose.** The hero arrives once on load. In `Leak` the two terminals run in step once they come into view, the key lines resolve out of ciphertext and the transcript counts roll on the kit's `Combination` wheels; "Run again" replays them. In `Frame` (the desktop app's page) the kit's `HoldToConfirm` really revokes the open session in the picture. Nothing moves because the page scrolled. Buttons and links answer the pointer, and the vault mark moves one part at a time: its bolts draw back before its ring turns. The pictures that loop have no pause control: each rests while it is off screen, and everything rests under reduced motion. This leaves the WCAG 2.2.2 (Pause, Stop, Hide) gap open, by the owner's choice.
- **Pictures a visitor can work.** `Mcp` draws an agent, Locksmith and six tools it reaches, with a pulse on every open line; picking a tool or switching a line of the policy runs the calls again (`src/policy.ts`). In `Secrets`, pressing a sealed value runs ciphertext through the cell and it locks again.
- **Console pages.** `Walkthrough` shows the real console on its sample data, saved as plain HTML in `public/console` (no script, one stylesheet with only the rules in use). Each loads when its line is first reached, follows the page's theme, and is the console's own phone layout in a narrow frame. When one of those pages changes in `apps/web`, run `npm run console-pages -w @locksmith/site` and commit what it writes; the addresses are in `console-pages/draw.tsx`, the list in `src/screens.ts` and the words in `WALKTHROUGH`.
- **Transitions.** Between the pages the header holds still (cross-document view transitions), and the light or dark theme spreads as a circle from the toggle. Both are skipped under reduced motion and where the browser has neither.
- **The agents' own marks.** `public/agents` holds the marks of the coding agents with a plugin in `integrations/`, from the CC0 sets named in `icons-credits.json`. Each mark belongs to its owner and names a tool Locksmith works with, nothing more. `public/tools` holds the marks of the tools in the `Mcp` picture, from the same set, with its own `icons-credits.json`.

## Growing the page

- **Words** are in `src/content.ts`. A line says something is built only when it is in this repository today; when something ships, change its line.
- **Sections** are one file each in `src/sections/`, in the order `src/App.tsx` lists them. A new section (pricing, docs, customers) is a `<section>` with one `.wrap`, its `h2` first, then its content; add a line in `App.tsx` and, if it deserves one, a link in `Nav.tsx`. Keep it to one screen of content.
- **Each product has a page** at `/products/<id>/`: one `index.html` in a folder of that name, all served by `src/product.tsx`, which shows the product whose id is in the address (`src/sections/ProductPage.tsx`): a first screen with the product's emblem (the vault on two engraved bands that turn against each other), then the product live, as the home page draws it or in a picture of its own (the smith commands, the action's workflow, the SDK's first call, the agents' marks), then the other products. Its words are `PRODUCT_PAGES` in `content.ts`, each taken from the repository. A new product is an item in `content.ts`, its fragment in `Products.tsx`, a folder with an `index.html`, and its id in `vite.config.ts`. The nav's Products menu and the tiles of `/products/` list them from `content.ts`.
- **Pages** of their own (`/products/`, `/pricing/`) are an `index.html` in a folder of that name, an entry in `src/` that wraps its sections in `Subpage` (`src/pages.tsx`), and a line in `vite.config.ts`'s `input`. Link them from `Nav.tsx`, the footer in `Closing.tsx`, and the home section they grow out of.
- **Legal pages** (`/terms/`, `/privacy/`, `/acceptable-use/`, `/dpa/`, `/subprocessors/`) are one file each in `src/legal/`, all drawn by `src/legal-page.tsx` and `src/sections/Legal.tsx`. What only the owner can say (the company, contacts, governing law, retention periods, regions, the effective date) is in `src/legal/facts.tsx`; a missing one shows as `[CAPITALS IN BRACKETS]`, and `src/legal.test.tsx` fails while any page, `SECURITY.md` or the docs' security page holds one. Every claim about the product follows the code it names in the file's first comment: change the page when that code changes, and add a provider to the sub-processors list before it receives data. The pages are drafts until counsel has reviewed them.
- **Page layout and display type** are in `src/site.css`.

## The waiting list

The form posts `{"email": "...", "source": "site"}` as JSON to the address in `VITE_WAITLIST_URL`, set at build time. Any 2xx answer means saved; 400 or 422 means the address was refused; 429 means slow down. The endpoint must allow the site's origin (CORS) for `POST` with a `content-type` header.

Without `VITE_WAITLIST_URL` the form tells the visitor that the list is not connected and saves nothing. The endpoint is not in this repository.

## Hosting

Cloudflare serves `dist/` as Workers static assets (`wrangler.jsonc`, headers in `public/_headers`). Cloudflare Workers Builds builds `main` from the repository root and deploys it; the repository holds no Cloudflare or cloud token.

The Workers Builds settings of the `locksmith-site` Worker (the Cloudflare dashboard holds them, so change them there and here together):

| Setting | Value |
|---|---|
| Branch | `main`, root directory `/`, no preview builds |
| Build command | `npm ci --no-audit --no-fund && npx turbo run build --filter=@locksmith/site` |
| Deploy command | `npx --yes wrangler@4.174.0 deploy -c apps/site/wrangler.jsonc` (wrangler pinned; bump it on purpose) |
| Build variables | `VITE_WAITLIST_URL` (the prod waiting list URL), `NODE_VERSION=24` |
| Watch paths | `apps/site/*`, `design-system/*`, `packages/*`, `package.json`, `package-lock.json`, `turbo.json` |

A build starts when such a path changes on `main`. It does not wait for this repository's CI after the merge: `main` only takes PRs whose required checks passed, so what deploys is already tested.

