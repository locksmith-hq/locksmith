# Locksmith landing page, second take

A second, independent design of the landing page, to compare with `apps/site`. One static page with no framework: plain HTML, CSS and a few small TypeScript modules. It says what Locksmith is, shows how far along it is, and collects emails for the waiting list.

It does not use the design system's components. It uses the design system's tokens (`@locksmith-hq/ui/styles/tokens.css`), both font families, and the mark and wordmark drawn to the same geometry and rules.

```sh
npm run dev --workspace apps/site-v2     # http://127.0.0.1:5175
npm run build --workspace apps/site-v2   # static files in apps/site-v2/dist
npm test --workspace apps/site-v2
```

## What is on the page

| Section | File | What it does |
|---|---|---|
| Hero | `src/cipher.ts`, `src/decode.ts` | A field of ciphertext behind the heading; the heading resolves out of ciphertext once on load |
| Demo session | `src/session.ts`, `src/demo.ts` | The visitor plays the agent. The answers follow the gateway's rules, with the real audit codes, refusal text and redaction marker. The ledger's hashes are real SHA-256, computed in the browser |
| One call through the gateway | `src/path.ts` | The section stays put while the page scrolls through the five steps |
| Who can read a value, what is built, open source | `index.html` | Words only |
| Waiting list | `src/waitlist.ts`, `src/form.ts` | Two forms that act as one |

Everything that moves stops for `prefers-reduced-motion` and for the page's own pause button, and the page reads in full with scripts off.

## Growing the page

- **Words** are in `index.html`. A line is marked as built only when it is in this repository today; when something ships, change its `data-state`.
- **A new section** is a `<section>` in `index.html` and its styles in `src/styles.css`. Behaviour, if it has any, is one module wired in `src/main.ts`.
- **The demo session** must never show a credential. `src/session.test.ts` checks that.

## The waiting list

The form posts `{"email": "...", "source": "site-v2"}` as JSON to the address in `VITE_WAITLIST_URL`, set at build time: the same endpoint and contract as `apps/site`. Any 2xx answer means saved; 400 or 422 means the address was refused; 429 means slow down. The endpoint must allow the site's origin (CORS) for `POST` with a `content-type` header.

Without `VITE_WAITLIST_URL` the form tells the visitor that the list is not connected and saves nothing. The endpoint and the hosting are not in this repository.
