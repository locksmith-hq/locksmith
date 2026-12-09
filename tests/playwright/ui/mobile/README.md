# Mobile (`mobile` project)

No tests yet. The project runs on the dev stack, like `web`, with a phone's screen, touch and user agent
(`devices["Pixel 7"]`), so a test here checks the web console as it works on a phone. It can import the same
fixtures as `ui/web` (`fixtures/console.ts`).

To check another device, add a project next to it in `playwright.config.ts` (for example `mobile-webkit` with
`devices["iPhone 15"]`) pointing at the same folder.

A native mobile app, when there is one, is not something Playwright can drive. Its UI tests would use the app
platform's own runner; its calls to the backend can still be tested from `backend/`.
