# Desktop app (`desktop` project)

No tests yet. The project is in `playwright.config.ts` with its own stack, `E2E_STACK=desktop`.

Playwright drives Chromium, Firefox and WebKit, not the webview inside a built Tauri app. So this project tests the
desktop app's screens (`apps/desktop/src`) in Chromium: the stack starts `apps/desktop`'s Vite dev server, and each
test replaces the Tauri commands with `mockIPC` from `@tauri-apps/api/mocks` before the page loads
(`page.addInitScript`). That covers what the user sees and clicks; the Rust side of each command keeps its own tests
in `apps/desktop/src-tauri`.

To start it: give the `desktop` stack a `webServer` in `playwright.config.ts` (`cwd: "../../apps/desktop"`), add a
`fixtures/desktop.ts` that installs the IPC mocks, then add `*.spec.ts` files here.

Tests of the packaged app itself (the real webview, the tray, the OS keychain) need WebDriver, which Tauri supports
through WebdriverIO, not Playwright. If they are ever needed, they get their own folder under `tests/`.
