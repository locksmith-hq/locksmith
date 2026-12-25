# @locksmith/emails

The look every Locksmith email shares, built on [react-email](https://react.email): the console's logo, its font
(Chakra Petch, Azeret Mono for tags) and its colours, light and dark.

| File | What it holds |
|---|---|
| `src/brand.ts` | `Layout` (logo, card, footer); text: `Eyebrow`, `Title`, `Paragraph`, `Heading`, `linkStyle`, `MoreLink`; structure: `Stats` (number tiles), `Callout` (a toned box), `SectionHeader` (title, count, hairline), `List` (dot, tag, title link, second line), `Details` (label and value rows), `Steps` (what to do first, second and third), `Badge`; `Action` (the primary button); the colour tokens; `imagesIn(html)`, the pictures an email needs |
| `src/notification.ts` | `NotificationEmail`: the email of one console notification, composed from the parts above |
| `src/template.ts` | Renders `NotificationEmail` once per tone with placeholders, for the Rust API to fill in: `npm run templates -w @locksmith/emails` writes `services/control-plane/src/notify/email_template.json` and `email_samples.json` (real renders the API's tests compare against). `src/template.test.ts` fails when either file is out of date |
| `src/catalog.ts` | Every email the API sends, each wording, from `services/control-plane/src/notify/email_catalog.json` (written by the API's own code), rendered to look at. `just emails` writes them as pages; `just e2e-emails` checks them in a browser |
| `src/hosted.ts` | The logo and the icons the website serves from `apps/site/public/email`, for the emails whose sender takes no attachments. `npm run templates -w @locksmith/emails` writes them; never rename or remove one, sent emails name it |
| `src/icon.ts` | The small icon beside a section's name: `SECTION_ICONS` says which section has which, and a new section needs a row there. The shapes are the console's lucide icons in `src/icons.generated.ts`: `npm run icons -w @locksmith/emails` draws them with Chromium |
| `src/logo.ts` | The logo: the landing page's wordmark with its mark (`<Wordmark mark="left" />`, light theme) on its own white cover, 3x, generated: `npm run logo -w @locksmith/emails` draws it with Chromium |

How it behaves in a mail client:

- Inline styles carry the light theme. A `prefers-color-scheme: dark` block repaints the clients that honour it
  (Apple Mail, iOS Mail, Outlook for Mac). Gmail and Outlook for Windows show light or invert it themselves.
- The logo is the full wordmark on its own white cover, with no header bar. The cover is part of the picture, and no
  client recolours a picture, so it reads the same in light and dark. In dark mode the button turns white to match.
- The logo and the icons are sent with the email as inline images (`cid:`), so they need no hosting and no "show
  images" click. Whoever sends the HTML must attach what `imagesIn(html)` returns (the API's mailers do the same from
  the generated template), or a picture shows as broken.
- An icon has one shade for light and dark, at 3:1 or better on both cards. In a `Badge` it is decoration: the words
  beside it say the same, and no one shade reaches 3:1 on both of the teal badge's fills.
- Chakra Petch loads from Google Fonts where the client allows web fonts; elsewhere the system sans is used.
- The colours must equal `design-system/ui/styles/tokens.css`: `src/brand.test.ts` fails when they drift.

Used by the Rust API (`services/control-plane/src/notify/email.rs`) for console notifications: it sends this design without running Node, by filling the generated template. After changing `brand.ts`, `notification.ts`, `icon.ts`, the icons or the logo, run `npm run templates -w @locksmith/emails` and commit the result. The private `locksmith-cloud` repo keeps a copy of `src/brand.ts`,
`src/logo.ts`, `src/icon.ts` and `src/icons.generated.ts` for the owner hub's emails, so those files import nothing but each other, `react`, `@react-email/components` and Node.
