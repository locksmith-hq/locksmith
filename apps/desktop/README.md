# Desktop app

What agents do on this computer, and the user's answer when one asks. macOS and Linux; Tauri 2, a Rust side and a
webview built from the design system.

Two rules hold everywhere:

- **Nothing secret is stored on the computer** but the sign-in, in the OS keystore (`src-tauri/src/session.rs`). No
  secret value is ever shown or kept. `findings` reads a key left in a file only to seal it for the workspace, or to take it out;
  of a finding it keeps the file, the type, the name and the times (`findings.sqlite` in the config folder). The page of a
  finding shows the lines around the key; `findings/around.rs` masks every secret on them before they reach the window.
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
| `src/pages/<page>/` | One page: `index.tsx` exports `Page` and `useCount` (the number beside its name); `sample.ts` has its sample data. `go("findings/<page>")` and `go("recordings/<id>")` open one thing: in an `Item` the folder exports, or in the page itself, which gets it as `item` |
| `src/panel/` | The panel under the menu bar icon: a webview of its own, with fewer rights than the window (`capabilities/panel.json`) |
| `src/shell/` | Sign-in, the workspace and user menus (laid out as in the console), sidebar and the list of pages |
| `src/lib/` | `bridge.ts`, the only way to Rust and the API; `read.ts`, a read that stays fresh from live updates, never a timer |
| `src-tauri/src/<part>/` | One part (`agents`, `findings`, `panel`, `presence`, `quit`, `recordings`, `sandbox`, `settings`), a Tauri plugin: list its commands in `commands.txt`, handle them in `mod.rs`, call them with `call("plugin:<part>\|<command>")` |
| `src-tauri/src/` | What the parts share: `session.rs` (`Session::pass` gives the token), `api.rs` (`send`), `live.rs`, `tray.rs` |

Rust tells the window `live` (the topics that changed; none means read everything), `offline`, `signed-out` and
`open-page`.

A click on the menu bar icon opens the panel, and the other button opens the icon's menu. Some Linux desktops (GNOME) open
the menu on every click, so whatever the panel leads to is in the menu too. On Wayland the desktop, not the app, decides
where the panel appears.

## Recordings

`src/pages/recordings` shows what the agents of this computer did, as Agent Audit (`agent-audit/`) recorded it, on every
plan. The window asks the Rust part `src-tauri/src/recordings`. **A recording that is on this computer is read here, on
every plan**, and only one that is not is read at the server:

- `recordings/local.rs` reads from the recorder, over a socket that hands each user only their own
  (`agent-audit/crates/locksmith-agent-audit/src/local.rs`). The recorder keeps a SQLite index of its recordings and answers
  from that as the server would, search and filters included (`asked.rs` there); only the lines of an opened recording come
  from the recording itself. A recorder from before the index only hands out recordings: then this part reads all of them
  and takes the names with `agent-audit/crates/agent-audit-core/src/names.rs`. On Free that is all, and nothing leaves the
  computer.
- `recordings/both.rs`, on plans whose server keeps recordings (`security_watch`), adds those that only the server still has:
  the recorder keeps them for a month. What is here shows at once. The server is asked for its list beside that, at most
  once a minute and never because an agent did something. One that was changed on the computer after it was written is read
  at the server, which has the lines as they were. After an upgrade the page offers Connect.

Without the server the page goes by the plan it last heard of.

**It is live, without a timer.** `recordings/follow.rs` keeps a connection to the recorder, which says that something was
written (what was blocked is written too), never what. The part passes that on as the `live` topic `recordings`, at most
once in three seconds and only while a window can be seen. The app keeps the list (`recordings/mirror.rs`) and asks the recorder
only for the recordings that changed since (`changes`); the page in turn gets only the rows it does not have. An open recording
gets only the lines after those it has (`readNew`). What the user looks at does not move.
A recorder from before `follow` says no: then the page reads again when the window comes to the front.

**It says when it is behind.** A Mac with too much to do tells the recorder of events minutes after they happened. Then the
page, and a recording whose agent is open, say so with the number of minutes (`recordings/late.tsx`), from half a minute on
until it caught up. A recorder from before `late` says nothing, and neither does the page.

**Running or Idle** is what the agent says itself (`recordings-state.ts`): a turn in its session file, a command or helper that it
started and did not wait for (a command for 30 minutes at most, because a server never ends), and for Claude Code also its own
`~/.claude/sessions/<pid>.json`, which the app reads (`ls_agents::at_work`), so that a recorder that is minutes behind on a busy
Mac changes nothing. An agent that says none of it runs until a minute after its last event. One that is open and that nobody
wrote to is not counted, and is folded in the list.

**A recording is called what the agent calls the conversation** (the recorder's `title` rows; its README has where each agent
keeps that), and like its project when there is no name. The agent is told by its icon, and in words only to a screen
reader or when it has no icon of its own. "Sites reached" names the sites in a tooltip (`recordings-sites.tsx`).

**Findings count what agents did with each file** (`findings/Counts.tsx`): "Agent reads" and "Sent out", from what the
recorder here kept in the last 30 days. In the table they are one Secrets column, which also has what was blocked and looks
like that of the recordings (`recordings/secret-amount.tsx`); its cards name the agents, when, and the sites. A count is the
least it can be: the same read or destination in one recording counts once in 15 minutes, and a read once for each process.
It is of the file, so two keys in one file have the same. The recorder tells of reads only for files that
`ls-secret-files` names, so a `.zshrc` that nobody was seen to read has a dash, not a zero. It leaves out a program that
signs in with its own file, such as `aws`, and the text beside such a zero says so.

**Findings has the secrets that agents saved in temporary files on a tab of their own** (`findings/Temporary.tsx`, read by
`recordings/temporary.rs`). They come from the recordings, not from the scan, which never sees such a file. The recorder
writes a `left_secrets` row with the name each secret has in the file it came from, or its type when its format says so,
before the file is deleted; a recording from an older recorder has none, so there the secret has no name. Each has a page
(`findings/temporary-<key>`) with all that was recorded of the file: its text without the secrets, its size, and who
created, read and deleted it, which the recorder tells from its index. While the file is still there, "Open file" opens it in the text editor; the window gives its key, never a path. The key is a hash, so it stays the same when the app starts again. What the user dismissed is
in `findings.sqlite`: these keys and times only.

**What the scan found is in a database of the app** (`findings.sqlite` in the config folder, `findings/store.rs`): the open and
the resolved findings, the files that were looked at with the time each was changed, and the folders the user added. So the
list is there at once after a start: only the files that had a key or changed since are read, and the whole scan comes after 12 hours, with
a new build of the app, or when the user asks. It has no key, no part or hash of one, and not where one stands. It is apart from the
recorder's `index.sqlite`, which is the administrator's, is made again from the recordings, and is there only while recording is on.

It also has which recordings the user has looked at (`looked`), for the number in the sidebar.

**The page is a table, and each recording opens on a page of its own** (`Page` and `Item`). The table
(`recordings-table.tsx`) is the console's too, which adds the machine and the user and lists only recordings in which
secrets were read or sent out. Here it has all of this computer. Whoever comes back from a recording finds the search,
the filters and the page of the list as they left them.
Its Secrets column has an icon and a number for each kind, and its tooltip (`recordings-tip.tsx`) lists the secrets, with
the sites they were sent to: files with secrets the agent read, how many of them were
temporary (a secret was copied into one, and it was deleted), files whose secrets were sent out, and what was blocked.
Each file is on one line: a long path keeps its last folders, and a long name its beginning and its end.
What an app read that the agent installed is told apart and never in the number.
Its Activity column counts the commands the agent called a tool for (`Called` in `recordings/local.rs`), not the programs
that those started: one build starts thousands.

**An opened recording is a conversation**, the newest exchange on top (`conversation.tsx`, `exchanges.ts`): how each prompt
begins at the right, the agent's final response at the left, and under it icons that count what it did and name it in a
tooltip (`facts.ts`). The recorder saves these words on this computer only, without the secrets it recognizes. A recording
of an older recorder has none, and shows what was done alone. A search shows the matching actions instead
(`moment-item.tsx`). "Load more" goes on to older ones, and a conversation that was taken up again is one entry.

**A click on a response, or on one of its icons, opens the side panel** (`panel.tsx`), for that response or the entire
session. It has, from the top:

- Recording findings (`recording-findings.tsx`): secrets that were transmitted, accessed or refused, one line each, with a
  button to the finding. `traces.ts` works out which program read a secret and where it went. What the recording's summary
  names and no loaded line tells of is looked up by itself.
- Secret path (`secret-path.tsx`, laid out by `path-layout.ts`, drawn by React Flow): from the agent over its command and
  the program to the secret and where that ended.
- Execution timeline (`execution-timeline.tsx`, `execution.ts`, zoomed by d3): each command on one clock with the programs
  it started. A long pause is shortened.
- What is known of the selected item (`picked-facts.tsx`). Selecting one in the list or a graph selects it in all of them.
- Commands and tool calls, newest first. `recordings-moments.ts` puts steps of one kind that follow each other together
  ("Edited 3 files"), and commands stand with their parts on lines of their own (`shell.ts`).

The page of a finding has the same recording findings of its file, from the 10 newest recordings that involve it
(`findings/RecordingFindings.tsx`). No secret value is shown: the recorder removes it before a line is written. d3 assigns
to what objects have from `Object.prototype`, which the app freezes; the plugin in `vite.config.ts` makes that work.

The `recordings-*.ts` files know nothing of the app, so another page that shows recordings can use them.

**Agent Audit is turned on here.** `this-computer.tsx` says what recording still needs, with the one step that is left, and
the same stands on top of the other pages until it is closed. `recordings/here.rs` asks the system for an
administrator's password (`osascript` or `pkexec`). The computer's token is made only after the yes and goes through a pipe
that only the user can open, never on a command line, in a file or in the window. On Free no token is made.

**Agent Audit is updated with the app.** The installed recorder is a copy that only an administrator can replace, so a new
version of the app does not change it by itself. The `.deb` and `.rpm` do: they are installed as root, and
`recordings/after-install.sh` puts the new recorder in place without another question. On macOS the recorder does it itself,
some seconds after the new app is there, when the new one is signed with the certificate this one was built with and has a
higher build number (`agent-audit`, `renew.rs`). It never runs what lies in `Locksmith.app` as it is: the user's own
programs, agents too, can write there, and the recorder runs as root. When it does not take over in a minute and a half (a
build signed by nobody, a recorder from before it could), the same banner asks to allow it, with the password, and the one
from before goes on recording until then. macOS keeps Full Disk Access as long as the certificate is the same.

**Recording goes on after Quit, unless the user chose otherwise.** The first Quit says so in a small window
(`src-tauri/src/quit`, `src/quit`, `?quit`), and Settings has the switch (`after-quit.tsx`). Off asks for the administrator's
password once. The app then tells the recorder that the user quits it, on a connection it keeps while it is open
(`recordings/open.rs`), and the recorder ends when no agent runs. The next start of the app starts it again without a
password. Only Quit in the app's own menus and in the Dock counts. A shutdown, a crash or another program that ends the app
stops no recording. The times without one stand between the recordings in the list. The switch is locked on where the
workspace's plan keeps recordings or the computer sends them.

**Removing the app removes all of it.** The recorder and its blocking, the app's programs, and the hooks, MCP servers,
sandbox settings and login item it set up. The recordings on this computer stay.

- The `.deb` and `.rpm` do it before they are removed (`recordings/before-remove.sh`). A recorder that joined with an
  enrollment key is an administrator's and stays.
- On macOS an app that goes to the Trash runs nothing. The recorder hears of it from the system and leaves 2 minutes later,
  because a new version also takes the old one away for a moment (`agent-audit/crates/locksmith-agent-audit/src/leave.rs`).
  It stays when an agent it records took the app away, or when the app went while nothing recorded: agents need no password
  for that, and must not end their recording so. An agent that makes another program do it, such as Finder, is not told
  apart from the user.
- On a Mac without the recorder the hooks see at the next tool call that the app is gone. They go on blocking and ask the user
  in a window of the system whether they go too (`crates/ls-agents/src/leave.rs`).

**Agent hooks are turned on by the user too** (`src/pages/agents/hooks.tsx`, `src-tauri/src/agents`). Until then the app finds
agents and changes none of their settings. The Agents page asks, and Settings has the switch. While they are on, each agent
has Locksmith's hook and MCP server in its own settings, an agent that is installed later gets them, and what is removed is put
back. Off takes them out of every agent's settings; a file that cannot be changed is named, and tried again. The choice is in `hooks.json` in the app's data folder. An app from before
there was a choice added the hooks without asking; where they still are, they stay and the switch is on.

**A workspace can keep agent hooks on** (`src-tauri/src/agents/kept.rs`). Its owners and admins set that in the console under
Agent Gateway > Policies. The app reads it from `GET /v1/orgs`, for all of the user's workspaces: while one asks for it the
hooks are added without asking, the switch is locked and names the workspace, and Rust refuses to turn them off. What was last
heard counts while the server cannot be reached. A change arrives with the live updates; on a server without them it can take up
to 6 hours. When no workspace asks any more, the user's own choice counts again. The app
enforces this while it runs; somebody who administers the computer can still quit or remove the app.

`recordings/guard.rs` turns the blocking of secret files on and off, where the recorder can do it.

The app works without the recorder, and `scripts/desktop-package.sh` does not build it. `--program <file>` puts one beside the
app. On macOS `--helper <folder>.app` puts a signed app in `Locksmith.app/Contents/Helpers`: macOS shows a program that
needs a permission of its own with the name and icon of the app it is in.

## Commands

- `npm run dev` here opens the window in a browser with sample data (`?signed-out` for the sign-in page, `?panel` for the menu bar panel, `?quit` for the message at the first Quit);
  `npm exec -- tauri dev` runs the app.
- `just desktop-package` builds the packages for this computer: a `.deb` and an `.rpm`, or `Locksmith.app` and a
  `.dmg`. They carry `smith` and `locksmith-mcp`, and on Linux the files polkit needs. They are not signed by Apple and
  not part of a release yet.
  To try a branch on a Mac without building there, run the `ci-platforms` workflow on it with `desktop_app` on, and
  download `locksmith-desktop-macos` from the run.
  `locksmithd` is left out on purpose: it keeps secrets on the computer, which this app never does. The hooks and the MCP
  server's workspace tools work without it; `install.sh` installs it for the commands that need it.
- `npm test` here, and `just desktop-test` for the Rust side.
