# @locksmith/emails

The look every Locksmith email shares, built on [react-email](https://react.email): the console's logo, its font
(Chakra Petch, Azeret Mono for tags) and its colours, light and dark.

| File | What it holds |
|---|---|
| `src/brand.ts` | `Layout` (logo, card, footer); text: `Eyebrow`, `Title`, `Paragraph`, `Heading`, `linkStyle`, `MoreLink`; structure: `Stats` (number tiles), `Callout` (a toned box), `SectionHeader` (title, count, hairline), `List` (dot, tag, title link, second line), `Details` (label and value rows), `Badge`; `Action` (the primary button); the colour tokens; `LOGO_IMAGES` |
| `src/logo.ts` | The logo as PNGs (light and dark, 3x), generated: `npm run logo -w @locksmith/emails` draws the kit's `<Wordmark size={18} mark="left" />` with Chromium |

How it behaves in a mail client:

- Inline styles carry the light theme. A `prefers-color-scheme: dark` block repaints the clients that honour it
  (Apple Mail, iOS Mail, Outlook for Mac). Gmail and Outlook for Windows show light or invert it themselves.
- The logo is sent with the email as inline images (`cid:`), so it needs no hosting and no "show images" click.
  Whoever sends the HTML must attach `LOGO_IMAGES` (the API's mailers do).
- Chakra Petch loads from Google Fonts where the client allows web fonts; elsewhere the system sans is used.
- The colours must equal `design-system/ui/styles/tokens.css`: `src/brand.test.ts` fails when they drift.

Used by `apps/api` (console notifications). The private `locksmith-cloud` repo keeps a copy of `src/brand.ts` and
`src/logo.ts` for the owner hub's emails, so `brand.ts` imports nothing but `react` and `@react-email/components`.
