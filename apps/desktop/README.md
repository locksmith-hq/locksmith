# Desktop app

What agents do on this computer, and the user's answer when one asks. macOS and Linux; Tauri 2, a Rust side and a
webview built from the design system.

Two rules hold everywhere:

- **Nothing secret is stored on the computer** but the sign-in, in the OS keystore (`src-tauri/src/session.rs`). No
  secret value is ever shown or kept. `findings` reads a key left in a file only to seal it for the workspace.
- **The window is not trusted.** It has no token. It asks Rust for one of a few commands, and
  `src-tauri/src/api.rs` lists the API paths it may use. It cannot approve a request: approving asks the user through the
  system first, in Rust (`presence`).

The app shows the workspace's plan in Settings but no price, and it takes no payment: owners and admins open the
console's billing page from there, on the workspace the app shows (`#/workspace/<id>/billing`). A self-hosted install has
no bill, so no button.

The window is laid out as the console, with one thing of its own: the top bar names this computer and the agents working
on it (`src/shell/Computer.tsx`), where the console has its projects.

## Where a change goes

Each page and each Rust part is a folder of its own, so two pieces of work do not touch the same file.

| Folder | What it is |
|---|---|
| `src/pages/<page>/` | One page: `index.tsx` exports `Page` and `useCount` (the number beside its name); `sample.ts` has its sample data |
| `src/panel/` | The panel under the menu bar icon: a webview of its own, with fewer rights than the window (`capabilities/panel.json`) |
| `src/shell/` | Sign-in, the workspace and user menus (laid out as in the console), sidebar and the list of pages |
| `src/lib/` | `bridge.ts`, the only way to Rust and the API; `read.ts`, a read that stays fresh from live updates, never a timer |
| `src-tauri/src/<part>/` | One part (`agents`, `findings`, `panel`, `presence`, `settings`), a Tauri plugin: list its commands in `commands.txt`, handle them in `mod.rs`, call them with `call("plugin:<part>\|<command>")` |
| `src-tauri/src/` | What the parts share: `session.rs` (`Session::pass` gives the token), `api.rs` (`send`), `live.rs`, `tray.rs` |

Rust tells the window `live` (the topics that changed; none means read everything), `offline`, `signed-out` and
`open-page`.

A click on the menu bar icon opens the panel, and the other button opens the icon's menu. Some Linux desktops (GNOME) open
the menu on every click, so whatever the panel leads to is in the menu too. On Wayland the desktop, not the app, decides
where the panel appears.

## Commands

- `npm run dev` here opens the window in a browser with sample data (`?signed-out` for the sign-in page, `?panel` for the menu bar panel);
  `npm exec -- tauri dev` runs the app.
- `just desktop-package` builds the packages for this computer: a `.deb` and an `.rpm`, or `Locksmith.app` and a
  `.dmg`. They carry `smith` and `locksmith-mcp`, and on Linux the files polkit needs. They are not signed by Apple and
  not part of a release yet.
  `locksmithd` is left out on purpose: it keeps secrets on the computer, which this app never does. The hooks and the MCP
  server's workspace tools work without it; `install.sh` installs it for the commands that need it.
- `npm test` here, and `just desktop-test` for the Rust side.
