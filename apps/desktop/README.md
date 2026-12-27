# Desktop app

What agents do on this computer, and the user's answer when one asks. macOS and Linux; Tauri 2, a Rust side and a
webview built from the design system.

Two rules hold everywhere:

- **Nothing secret is stored on the computer** but the sign-in, in the OS keystore (`src-tauri/src/session.rs`). No
  secret value is ever shown or kept. `findings` reads a key left in a file only to seal it for the workspace, or to take it out;
  of a finding it keeps the file, the type, the name and the times (`findings.json` in the config folder).
- **The window is not trusted.** It has no token. It asks Rust for one of a few commands, and
  `src-tauri/src/api.rs` lists the API paths it may use. It cannot approve a request: approving asks the user through the
  system first, in Rust (`presence`).

The app shows the workspace's plan in Settings but no price, and it takes no payment: owners and admins open the
console's billing page from there, on the workspace the app shows (`#/workspace/<id>/billing`). A self-hosted install has
no bill, so no button.

The window is laid out as the console, with one thing of its own: the top bar names this computer and the agents running
on it (`src/shell/Computer.tsx`), where the console has its projects.

It signs in to Locksmith Cloud, or to the self-hosted server a user gives on the sign-in page. A company can set its
server for a computer (`src-tauri/src/managed.rs`); users then sign in there and are asked nothing:

- macOS: the key `server` for `dev.locksmith.desktop` in a device management profile (for the computer or the user), or
  `sudo defaults write /Library/Preferences/dev.locksmith.desktop server https://locksmith.example.com`.
- Linux: `/etc/locksmith/desktop.json` with `{"server": "https://locksmith.example.com"}`.

## Where a change goes

Each page and each Rust part is a folder of its own, so two pieces of work do not touch the same file.

| Folder | What it is |
|---|---|
| `src/pages/<page>/` | One page: `index.tsx` exports `Page` and `useCount` (the number beside its name); `sample.ts` has its sample data |
| `src/panel/` | The panel under the menu bar icon: a webview of its own, with fewer rights than the window (`capabilities/panel.json`) |
| `src/shell/` | Sign-in, the workspace and user menus (laid out as in the console), sidebar and the list of pages |
| `src/lib/` | `bridge.ts`, the only way to Rust and the API; `read.ts`, a read that stays fresh from live updates, never a timer |
| `src-tauri/src/<part>/` | One part (`agents`, `findings`, `panel`, `presence`, `sandbox`, `settings`), a Tauri plugin: list its commands in `commands.txt`, handle them in `mod.rs`, call them with `call("plugin:<part>\|<command>")` |
| `src-tauri/src/` | What the parts share: `session.rs` (`Session::pass` gives the token), `api.rs` (`send`), `live.rs`, `tray.rs` |

Rust tells the window `live` (the topics that changed; none means read everything), `offline`, `signed-out` and
`open-page`.

A click on the menu bar icon opens the panel, and the other button opens the icon's menu. Some Linux desktops (GNOME) open
the menu on every click, so whatever the panel leads to is in the menu too. On Wayland the desktop, not the app, decides
where the panel appears.

## Paid pages

This app is the free product. Pages with private code (the Agent Audit recordings, on every plan in the official build)
live in the private `locksmith-cloud` repository; its build copies them in here, into folders that are git-ignored and empty in the open build. Nothing here
imports from them, so the open app builds and runs with the folders empty, like `apps/web`'s `console/paid.ts` seam.

- **A page** is a file in `src/paid/` that calls `registerPaid` (`src/paid.ts`). `src/main.tsx` loads `src/paid/*.tsx`
  before the first render, so the pages are in place when the sidebar is drawn; they sit between the open pages and
  Settings. A page gates itself (reads `/v1/entitlements` and shows an upgrade notice off-plan); the seam does not.
  Its `Banner` is shown across the top of the window, for something the user should finish there.
  Its `OfAgent` is shown beside each agent on Agents and Home, to lead to what the page has of that agent.
  Its `recorded` gives Home what agents did with secrets on this computer. Without it Home counts what the hooks blocked
  and says that reads and sends are not recorded.
- **A Rust part** a page needs is named in `src-tauri/src/paid/parts.txt`, with a folder `src-tauri/src/paid/<name>/`
  holding a `commands.txt` and a `mod.rs` that exposes `pub fn init() -> TauriPlugin<R>`, and its commands allowed for
  the window in `src-tauri/capabilities/paid.json`. `src-tauri/build.rs` reads `parts.txt`, inlines each part's commands,
  and generates the `mod` declarations and the plugin registration into `OUT_DIR`; the committed `src-tauri/src/paid.rs`
  seam includes that and exposes `plugins(builder)`, which `main.rs` always calls. So a private build only adds the
  git-ignored content and never edits a committed file, and the open build (no `parts.txt`) registers nothing.
- **A program** a part runs is built by the private build and put beside the app with
  `scripts/desktop-package.sh --program <file>`. On macOS `--helper <folder>.app` puts a signed app in
  `Locksmith.app/Contents/Helpers` instead: macOS shows a program that needs a permission of its own with the name and
  icon of the app it is in.

## Commands

- `npm run dev` here opens the window in a browser with sample data (`?signed-out` for the sign-in page, `?panel` for the menu bar panel);
  `npm exec -- tauri dev` runs the app.
- `just desktop-package` builds the packages for this computer: a `.deb` and an `.rpm`, or `Locksmith.app` and a
  `.dmg`. They carry `smith` and `locksmith-mcp`, and on Linux the files polkit needs. They are not signed by Apple and
  not part of a release yet.
  To try a branch on a Mac without building there, run the `ci-platforms` workflow on it with `desktop_app` on, and
  download `locksmith-desktop-macos` from the run.
  `locksmithd` is left out on purpose: it keeps secrets on the computer, which this app never does. The hooks and the MCP
  server's workspace tools work without it; `install.sh` installs it for the commands that need it.
- `npm test` here, and `just desktop-test` for the Rust side.
