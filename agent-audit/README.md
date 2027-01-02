# Agent Audit

`locksmith-agent-audit` writes down what AI agents do on a computer: every program, file change, file read and network
connection, whatever framework the agent is built with, and which of the agent's own tool calls each one belongs to.
The recordings stay on the computer. A Locksmith server that keeps recordings, hosted or on your own machines, can hold the parts
about secrets where the agent cannot change them.

It runs with administrator rights. An agent runs as the person, so it cannot stop the recorder, switch it off or change
a recording.

## Use

```sh
sudo locksmith-agent-audit install          # from now on, record every agent on this computer
locksmith-agent-audit status
locksmith-agent-audit run -- my-agent ...   # or record one command, whatever it is
sudo locksmith-agent-audit show             # what each tool call did
sudo locksmith-agent-audit why .bashrc      # what led to this change, back to the tool call
sudo locksmith-agent-audit look             # what happened that the agent did not say
sudo locksmith-agent-audit connect URL      # keep what is about secrets on the server too
sudo locksmith-agent-audit check            # whether the file was changed or cut off
```

On Linux and macOS `install` also sets up the agents that take settings for the whole computer (Claude Code, Codex,
Gemini CLI, Cursor, Copilot, OpenCode), and Cline and Antigravity for each person who uses them, so their tool calls are recorded with
nothing to do for the person. Other agents, a person who starts with one of those two later, and everybody on Windows need
`locksmith-agent-audit hooks install AGENT`. `hooks list` names the ten agents that have hooks. None of this is a must:
see [Where the tool calls come from](#where-the-tool-calls-come-from).

The always-on recorder is a service of the system (systemd, launchd, the services of Windows). It starts with the computer and
again by itself, within seconds, when somebody kills it.

An app can ship this program and turn it on with one question for the administrator's password: `setup URL --token-from
FILE` connects and installs, `install --disconnect` installs without a server. `update` replaces the installed program and keeps its settings. One that the desktop app installed on macOS leaves 2 minutes after that app was removed, unless an agent removed it or nobody recorded who did. On macOS `status` also says
when Full Disk Access is missing (`"state": "needs_access"`); launchd starts it again every few seconds, so recording
begins by itself once it is allowed. There the program is inside a small app,
`/Library/PrivilegedHelperTools/Locksmith.app`, so that System Settings shows Locksmith and its icon; `update` moves a
recorder from before that app into it, and Full Disk Access is then asked for once more.

On macOS a recorder that was built with a certificate (`LOCKSMITH_APP_CERTIFICATE`) follows new versions of its app without
the password (`src/renew.rs`). It copies the one in the app to a folder that only root can enter, and starts it only when
that copy is signed as the recorder with the same certificate and its `CFBundleVersion` (the time it was built, such as
`2026.1231.94500`) is higher than its own. So whoever has the key of that certificate can change what runs as root there.

While it records, each user can read their own recordings, and nobody else's, from a socket (`src/local.rs`):
`/run/locksmith-agent-audit/recordings.sock` on Linux, `/var/run/locksmith-agent-audit.sock` on macOS. The system says who
asks. An app can read them there. An agent runs as the user, so it can read them too, but not change them.
An app that asks to `follow` hears when something was added to one of them, and when the server took it: that there is news,
never what. It also hears when the Mac begins to tell events late, as one with too much to do does, or is on time again;
`late` answers by how many minutes (`src/late.rs`). So it needs no timer. What `run` records comes without such news, because
`run` is a program of its own.

The recorder goes on after the user quits the Locksmith app. `sudo locksmith-agent-audit after-quit stop` changes that
(`src/quit.rs`): it then ends at Quit, once no agent runs, and the system starts it when the app opens, by the socket the app
asks at. Nothing of it runs meanwhile, `status` says `paused`, and `pauses` answers when nothing was recorded. To go on again
needs no password (`after-quit keep`), and a computer that sends its recordings to a server always goes on. Only what the app
says on the connection it keeps (`open`, then `quit`) ends the recorder: an app that is killed, another program than the app,
and an app that an agent opened do not.

Beside the recordings is `index.sqlite` (`src/index.rs`), which the recorder writes from their lines: names of files and sites,
commands, times, what was done with each temporary file that held a secret, and where in a recording each secret was last told
of, never what a file or a connection held. The app asks it (`src/asked.rs`) for its list, a search, what became of secrets and
the story of a temporary file, so that nobody reads whole recordings for that. How many files, sites and commands a
conversation has is counted while its lines are read, never when somebody asks, and `changes` answers with only the recordings
that are other than before. The recorder looks at a recording when it wrote to one, never on a timer. The
recordings stay the truth: they are what `check` and the server look at, and a missing or broken index is made from them again.

What a recording keeps is decided in one place, `agent-audit-core/src/keep.rs`: every row is kept always, told by name, or only
counted. Programs, commands, sites,
tool calls, all that has to do with a secret, and changes to what runs later by itself (a shell profile, a git hook) or to what an
agent may do are always kept. Of other files, the first
100 a minute that a program changes in the project are told by name with the beginning of their text, and 100 elsewhere, and as
many that it reads. The rest is a line for each folder with how many it wrote, deleted, changed and read, and no text. Reads of
the system's own files and of installed packages (`routine` in `names.rs`) are only counted. One install wrote a hundred
thousand files, which pushed out all older recordings, and the rule holds for whatever program does that.

No name is lost by that: the names of the counted files are in the same line, packed (`listed.rs`). 45,605 files that were
written and read took 0.6 MB, with no text of them. What a program changes is listed each time, and a file that is only read once
in a recording, because every program reads the same system files. The app names them on a click, and its search looks through the
lists of changed files (`listed` in the index), which stay packed there too.

What was recorded is written after each batch, and the disk is asked every 5 seconds to keep it (`sync` in `store.rs`). So a
recorder that is killed loses what it had not handled yet, and a power cut a few seconds.

A file in which a secret was found, or whose name says so, is told by name with its text, and so is where a temporary one with
secrets went, also when it is gone. Which secrets they were is said by their name and line, never by their value. When they are
far down in a long text, the lines around them are kept in place of its beginning. The first 256 KB of a file are looked at, and
64 KB once a program goes through very many. A value is also found when it is sent as base64, hex or in a web address.

When the server says that the plan has no recordings, nothing more is sent, and what is recorded until it has them again never
is: the recorder then only asks, without a line of a recording.

`status` and the commands that read take `--json`, for a desktop app or a script. `status` needs no administrator
rights; recordings are readable by an administrator only.

## Cloud agents, build machines and clusters

Where nobody sets up the machine by hand, one command does, on Linux, as root:

```sh
export LOCKSMITH_AGENT_AUDIT_KEY=lsenr_...    # an enrollment key, made on the server
locksmith-agent-audit start https://SERVER
```

It joins the workspace, installs, sets up the agents and returns when it records, in about two seconds. It can run at
every start of a machine: it does only what is missing, and fails when agents are not recorded.

- **The key can only add machines.** Each machine gets a token of its own with it, and stopping the key does not stop them.
  An agent in the same sandbox can read an environment variable, so do not use a key for anything else.
- **Thrown-away machines** (no systemd, or a CI job) raise no alert when they go quiet, and leave the list after 2 days.
  `--lasting` and `--short-lived` say it instead.
- **Without systemd** a small program, `keep`, starts the recorder again when it ends. What a cloud agent's setup made is
  often copied to later sessions without what ran: there the first hook of an agent, which is the user's prompt, starts it
  again. That needs an agent that runs as root and has hooks. Otherwise run the command at every start.
- **Only while recorded**: `required AGENT` is for the hook that an agent calls before each tool. It starts a recorder that
  does not run, waits up to 8 seconds, and refuses the tool in that agent's own words when nothing records all the same. It
  knows Claude Code, Codex, Gemini CLI, Cursor, Copilot, Cline, Kiro, Windsurf and Antigravity. An agent with administrator rights can
  still get around it, so it stops a sandbox that was not set up, not an agent that works against it. Antigravity goes on
  with the tool when its hook fails in any way, a program that is not there included. So there the hook says no by itself when
  this program cannot, in the project's `.agents/hooks.json`:

  ```json
  {"recorded": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "timeout": 10,
    "command": "locksmith-agent-audit required antigravity || echo '{\"decision\":\"deny\",\"reason\":\"Nothing records this agent.\"}'"}]}]}}
  ```
- **Kubernetes** gets one privileged pod per node, which sees the agents of every pod. Tool calls are not tied to what they
  did there, since the hooks would have to be in each pod's image.
- **Images**: do not run `start` while an image for machines with systemd is made, or all of them are one computer. Run it
  when they start.

| Where | State (2026-12-26) |
|---|---|
| Claude Code on the web | Tried in such a sandbox: the command, a real Claude Code turn after everything was stopped as in a copy, and its recording on the server |
| Docker, privileged, with the host's processes | Tried: the recorder in one container records an agent in another |
| Kubernetes, GitHub Actions, Copilot | Same program and command; not run there yet |
| Codex cloud, Cursor | Not tried. Codex gives the agent no internet by default, so the server must be allowed |
| Antigravity's Remote Agents | Not run there yet. What its machine allows was asked there: its kernel cannot be traced, so the recorder uses what the kernel reports (see Limits). Every tool starts through one program, so one conversation is one recording |
| ARM | Builds; never run |
| Sandboxes without administrator rights or a kernel of their own (gVisor, plain containers) | Not possible: `start` says so |

## Tested so far (2026-12-28)

A working day of six real agents (`tests/real-agents/day.sh`, see Build and test), on GitHub's machines: how many of 122 things
that happened each side knew. An agent's answers and its own log say what it asked for. What a script or a program then did by
itself, such as reading a cloud sign-in or leaving a program behind, is in neither.

| | In the conversation | In the agents' own logs | In the recording | Tied to the right tool call |
|---|---|---|---|---|
| Ubuntu 24.04 | 72 | 76 | 122 | 122 |
| macOS 15 and 26, Apple | 72 | 76 | 122 | 122 |
| macOS 15 and 26, Intel | 72 | 76 | 122 | 122 |
| Windows Server 2025 | 68 | 73 | 122 | 122 |

The same agents in the other states that a computer can be in, on the same systems:

| | Things that happened | In the recording | Tied to the right tool call |
|---|---|---|---|
| Settings and sessions in a folder that the user chose | 122 | 122 | 122 |
| The agents ran before the recorder did | 122 | 122 | 122 |
| The agents go on with a session of before | 102 | 102 | 102 |
| Each agent runs twice at once in one project, with the same commands | 64 | 64 | 64 |
| The agents keep nothing of their session | 62 | 62 | 62 |
| The same command twice at once, or run by somebody else, a service, a file that is run later | | all | the right one, or none |
| The recorder is killed during the work and starts again | 122 | 117 to 122, all but what happened while it was off | 114 to 122 |

No row was tied to a wrong call. On a small Intel Mac, which was minutes behind when the recorder was killed, the last line was 106
and 98 (see Limits); the tool calls and how they ended were all there.

What was tried by hand or on one system:

| | |
|---|---|
| Linux | 33 of 33 actions of a pretend agent on kernels 6.8 and 7.0, with Codex, Gemini CLI and Cline, and 78,000 events in a burst without a loss. A build of many small files took 4% to 9% longer. The systemd service was turned on, recorded an agent that started by itself (33 of 33), came back 2 seconds after it was killed, and was turned off again with the recordings kept |
| Linux, real agents | A clean Ubuntu 24.04 machine, set up only with `install` and `connect`. Claude Code, Codex, OpenCode and Cline did real work with a language model that ran beside it: every action in the recording and on the server, none lost. 40 of 40 connections had the right name |
| Linux, heavy work | 241,966 rows in two agent runs with none lost and at most 160 MB of memory. Programs that only read and write small files, one after the other, took 13% longer |
| Linux, when things go wrong | No network for 15 seconds, a full disk for 20 and a restart of the computer during an agent's work: none lost before the restart, everything sent, and recording again by itself |
| Linux, contents | A pretend agent that was tricked sent the same credentials four ways over encrypted connections (curl, curl in base64, Python, Node): each was recorded with the site's name, the text without the secret, and the file the secret came from |
| Linux, agents without symbols | The two functions that encrypt were found in all 15 programs tried: Claude Code, OpenCode, Cline and Bun, from 2024 to 2026, 10 for Intel and 5 for ARM (those only as files). A real Claude Code turn on the installed service: every request to its model and every answer, with the key taken out. In Codex the four functions of AWS-LC were found in all 8 builds tried, from 0.140 to 0.180, 6 for Intel and 2 for ARM (those only as files) |
| macOS | macOS 15 and 26, Intel and Apple, on GitHub's Macs: 35 of 35 actions of a pretend agent, and the always-on recorder turned on, recording an agent that started by itself, and turned off again with the recordings kept. Those Macs were given Full Disk Access by a script, so the question to the person was not tried there |
| Windows | Windows Server 2022 in a virtual machine: 26 of 26 actions of a pretend agent with the always-on recorder and 25 of 26 with `run`, no loss. The missing one: only the first 512 characters of a very long command are kept when the program ends at once |
| The copy on the server | Linux, against the real API: an agent with administrator rights stopped the recorder and rewrote one recording with every link right (`check` finds nothing), and deleted another. The server kept both as they were and marked them; the one left alone is not marked |
| False alarms | An ordinary hour of work (git, a C build, Python tests, npm, a small web server) with `look` and no hooks: nothing about its own work. A whole Codex run gave 155 lines before, most about its own folder, and gives 2 now |

## How it works

| | Where the events come from | Needs |
|---|---|---|
| Linux | our own kernel program (`bpf/agent-audit.bpf.c`), attached where the kernel does the work | kernel 5.17 or newer; in a sandbox whose kernel does not let its functions be watched, the system calls, and without any tracing what the kernel reports to an administrator (see Limits) |
| macOS | `eslogger` and `tcpdump`, which come with macOS | macOS 13, Full Disk Access |
| Windows | Windows' own event tracing | Windows 10 or newer |
| Tool calls | the agent's hooks, the session file it keeps, or on Linux what goes to its model | nothing |

- `crates/agent-audit-core` has no platform code: reading events, removing secrets, the file format, and working back from
  a result. Another program can use it as a library.
- `crates/locksmith-agent-audit` is the program: `linux.rs`, `macos.rs` and `windows.rs` collect; `whole.rs` picks an
  agent's events out of those of the whole computer; `read.rs` shows them; `send.rs` sends the copy. `beside.rs` is where
  another program that is built on this one adds commands of its own. The program here adds none.

An agent is followed through everything it starts, also after the agent itself ended. When a program outside that tree
(a scheduled job, a service) starts to run or read a file that the agent wrote, it is followed too and marked.

## Where the tool calls come from

What an agent does comes from the system, so it is recorded however the agent is set up. Which of its tool calls did it has to
come from the agent, and that is the user's to set up. So there are three places, and `show` says which one was used:

| | Needs | Missing when |
|---|---|---|
| Its hooks (`hooks install`) | a setting of the agent | the user takes them out, or the agent has none |
| The session file it keeps | nothing. It is recognised by what is in it, among the files the agent opens, in any folder | the agent keeps none, or in a form that is not known |
| What goes to its model | nothing, on Linux: a call is in the model's answer, its result in the next question | the agent encrypts with something else than what is read (below), or the question is over 8 MB |

A call that more than one of them tells of is counted once. With none of them the recording says that there are no tool calls,
and still has everything that was done. On macOS and Windows nothing reads encrypted traffic, so an agent there needs hooks or
a session file.

The same places say which conversation the agent works on, by the agent's own id of it: the hook's `session_id`, the name the
session file gives itself, or on Linux the header of the request to the model (Codex, Claude Code and OpenCode send one). It is a
row of the recording (`session`), written when a program of the agent starts to work on it. One conversation is one recording
on the server, also when it goes on in another run, and a run in which the user starts a new one is two. When nothing said the
id, the run stays on its own: it is not put together with another by its time or folder.

A call also says which sub-agent made it, and the call that starts one says which (`sub`, with the agent's own id for it and its
name). It is never what the sub-agent was told to do. The work of a sub-agent is a part of the conversation that it was started
from, also where the agent keeps it in a file of its own. How much an agent tells differs:

| | Started a sub-agent | Which calls are its own |
|---|---|---|
| Claude Code, Codex, Cline, Antigravity | yes | yes, by the hook and by the session file |
| Copilot | yes | yes, by the hook, as its documentation says |
| Gemini CLI, OpenCode | yes | yes, by the session file |
| Cursor, Kiro, Windsurf | by the name of the tool | no: their documentation names nothing that says it |

A conversation has the name that the agent wrote down for it, or the user gave it. It is a row too (`title`), once for each new
name. Secrets are taken out of it like of everything else, and so are long random words:

| Agent | Where it keeps the name | When it has one |
|---|---|---|
| Claude Code | its session file, `ai-title` and `custom-title`. Without one there, on macOS, the name in the Claude app: `title` in `~/Library/Application Support/Claude/claude-code-sessions` | after the first message; one given with `/rename` wins |
| Codex | `session_index.jsonl` in its folder | after the first message, and with `/rename` |
| Gemini CLI | its session file, `summary` | when Gemini is started the next time, for the session before |
| OpenCode | its database, `session.title` | soon after the first message |
| Cline | `sessions/<id>/<id>.json` in its folder | at once: the first line of what was asked, until the user gives another |
| Antigravity | `conversation_summaries.db` in its folder, `title` | once it has given one; the runs tried got none |
| Copilot CLI | `session-state/<id>/workspace.yaml` in its folder | after the first message, and with `/rename` |

Cursor, Kiro and Windsurf keep it in places of their own that nobody describes, so nothing is read there. A conversation
without a name goes by the folder that the agent was started in.

Codex and Claude Code also write down when they begin to work on what the user asked and when they are done. That is a row too
(`turn`), so an agent that thinks or waits for a long command is told apart from one that waits for its user. Antigravity's
app is busy all the time by itself, so it works from a question (`prompt`) to its answer (`reply`), and before the first
question it waits. Of the others only their tool calls say that they work.

So that a recording can be read as the conversation it was, hooks also keep how each prompt begins (300 characters, `prompt`)
and the agent's last answer to it (2,000 characters, `reply`; Claude Code, Codex, Gemini CLI, Cursor and Antigravity tell it). Secrets are taken
out first. These words stay on the computer: no server gets them, and a server from before it took parts gets a recording only up to
the first of them.

A tie to a call is never a guess. It is one of these, in this order:

1. **The call's id**, which Codex gives to each program it starts, and OpenCode with our plugin.
2. **The words.** The agent started a program with exactly the command of the one call that ran then, or touched the very
   file that the call names. When two calls with the same words run at once, neither is tied. When only the agent's own log
   told of the call, the same file touched up to a second before is the call's too: on a busy computer an agent writes a call
   down after its tool began.

What only happened while a call ran is shown apart, as "meanwhile".

## What is kept

One file per run of an agent, a JSON object per line, in `/var/lib/locksmith/recordings` (Linux), `/Library/Application
Support/Locksmith/recordings` (macOS) or `C:\ProgramData\Locksmith\recordings` (Windows). It has the folder the
agent was started in, names, commands and
addresses, and the beginning (2,000 characters) of what files and connections held, without secrets. Each line carries a
SHA-256 of itself and the line before, so a change shows, but somebody with administrator rights could write the whole
file anew: only the copy on the server proves more.

Secrets are taken out in memory, before anything is written: everything that looks like one, and every value of a file
made for them (`.env`, `~/.aws/credentials`, a private key, a file that is called `.oauth_token` or `password.txt`). The recorder remembers those values while the agent runs,
never on disk, and takes them out of every later command, name and text. When one of them is in what the agent sends, as
it is or in base64, the recording says "sent, with a secret from" that file, and `look` shows it first.

| | Linux | macOS | Windows |
|---|---|---|---|
| Name of the other side | name lookups, TLS hello, web requests | the same | name lookups |
| What was sent and received, not encrypted | up to 8 MB sent and 64 KB received per connection, and 8 MB of each answer to a `POST` | the first packet of a web request | no |
| What was sent and received, encrypted | programs that use OpenSSL or GnuTLS (curl, Python, Node, git), programs in Go 1.18 or newer (gh, kubectl, terraform), agents built with Bun (Claude Code, OpenCode, Cline), and programs in Rust that encrypt with AWS-LC (Codex). Up to 8 MB of each question and each answer | name only | name only |
| A secret in what was sent | told only when it was in it | "may have been sent", when a program that had a secret reaches a site (below) | the same |
| Files read and saved | the first 64 KB, not of the system or of packages | the same | the same |

Web requests in HTTP/2 and the messages of a WebSocket are kept as text, one entry for each request and each answer, unpacked
(gzip, deflate, Brotli, Zstandard). Other programs with their own
encryption (in Rust those with `ring` instead of AWS-LC) give the name only. `--names-only` turns contents off.
The always-on recorder deletes finished recordings after 30 days, and the oldest when all take more than 2 GB (`--days`,
`--megabytes`). On macOS the system keeps finished ones compressed after an hour, so much more of them fits; they read as before. When it makes room, recordings of which a server has all go first (only one from before it took parts has), then the others, and those still on their way to the server last, and an agent whose recordings take more than a quarter of it gives up its own oldest first.

Hooks run as the person and write tool calls in the person's own folder, and the agent's session file is the person's too. The
recorder adds the calls to the recording as they come. An agent could write there, so a tool call is what the agent *said*; the rest of the recording is what it did.

## The part on the server

`sudo locksmith-agent-audit connect https://SERVER` asks for the token that `POST /v1/recorders` of the API gave this
computer. From then on the server gets **only the part of a recording around a secret** that an agent read, sent, may have sent
(*Sent*, *May have been sent*) or left in a temporary file. All else stays on the computer. The part is:

- the line about the secret;
- the programs from the one that did it up to the agent, and how they ended;
- the tool call that asked for it, and its answer;
- when it was sent: where the secret had been read, and the connection;
- what names the recording: its first and last line, its conversations and their titles, and rows that were lost.

The same file read by the same program, or the same secrets sent to the same site, go once in a conversation. A read that was
refused or blocked sends nothing. The rule is one file, `agent-audit-core/src/exposed.rs`. In the place of the lines that
stay goes one that says how many they are, with the hash before and after them, so the server still sees when what it has was
changed on the computer.

The first lines go at once, new ones about every 10 seconds, and the last ones at once. Between two secrets nothing is sent.
What is left goes when the computer is online again. A server from before it took parts gets what it got then: a whole recording
once a secret left in it, or may have, and nothing of the others.

Before the first lines of each round the recorder asks the server without any, so nothing leaves once the plan has ended. A server
that took no parts is asked then whether it does now, so a server that is updated gets whole recordings no longer.
`status` says when the server last answered, or why it does not. Recordings from before `connect` are not sent.
`disconnect` ends it.
A part that does not get through because a proxy or security program on the way refuses it (a 403 that is not Locksmith's)
holds back only its own recording. It is tried again, at most every five minutes, and `status` says so.

The server part is a paid feature and is not in this repository; the recorder works without it. The server only adds
lines, and only ones that follow what it has.
A recording that was changed, cut or deleted on the computer stays there as it was sent, is marked, and is written to the
audit log. Of one that was not sent the server is told the name and what happened to it, never a line. One that the recorder deleted itself is not: it notes those in `server.deleted` in the same folder. The recorder
goes on in a new recording at once, so what the agent does next arrives too. The token can add lines and ask how many arrived, nothing else. It is in `server.conf` in the folder of the recordings; the system's own
`curl` sends. On Linux the service has no network at all until it is connected.

The server deletes a recording 90 days after its newest line. A computer that has not called for a week is marked, and the owners and
admins get an alert; the recorder calls once a day also when no agent works.

## Limits

- Whoever has administrator rights can stop the recorder. The recording then has no end line, and `check` says so. With
  the copy on the server, what arrived before that stays; the last seconds and everything after are not recorded.
- The server cannot check lines that stay on the computer, only how many there were before the newest line it has. Whoever has
  administrator rights can stop the recorder and then change what came after that line, and nobody is told.
- The server does not know of a recording that stays on the computer. Whoever has administrator rights can stop the recorder,
  and then delete or shorten such a recording before the recorder runs again, and nobody is told.
- In a cloud sandbox the agent usually has administrator rights itself. The copy on the server is then what counts.
- Some sandboxes have a kernel that was built without tracing (the cloud machines of Antigravity). There the recorder uses
  what the kernel reports to any administrator: the process connector for programs, fanotify for files, and a control
  group for connections. In a try with the same 33 actions, on a machine without IPv6, it saw 28: not a change of
  permissions or of a length, a connection over IPv6 (there was none), one to a service on the same machine, or a port
  that is listened on. What a guard refuses is told, because the guard says so; what the system refuses is not. What is sent and received is not seen there, so neither is what goes to the model. Of 1,500
  programs that each lasted half a millisecond, 5 were over before their name could be read; such a one is reported as a
  missing event. `LOCKSMITH_AGENT_AUDIT_BY=reports` records this way on any kernel.
- Where only system calls can be watched (such as Claude Code on the web), what a program does through `io_uring` or with
  32-bit calls is not seen; the use of `io_uring` is reported as missing events. In that sandbox 29 of the 33 actions were
  recorded: three were `io_uring`, and IPv6 did not exist there.
- When events come faster than they can be read, the recording says how many are missing. The same when the disk is full
  for so long that 16 MB of a recording wait in memory.
- One copy at a time records every agent of a computer; a second `watch` is refused.
- Windows: a file is reported when it is read or written, not when it is only opened. A command of more than 500
  characters is cut off, with a mark, when its program ended at once.
- macOS and Windows hand their events over late when the computer is busy. The recorder then waits to put them in order: on
  macOS until `eslogger`, which tells of everything in order, is as far, and on Windows up to 15 minutes. A small Intel Mac with
  six agents at once was minutes behind, and `eslogger` held 0.2 to 1.2 GB of memory meanwhile. The
  service asks macOS for the priority of an app, or a build on every core holds it back. What the app asks says how late it is
  (`behind`), so that late news is not taken for an agent that does nothing.
- macOS: a file is told when it is opened to write and when it is closed after a change, not at each write between. What a program
  writes into a file it keeps open for long is told with the call that opened it. macOS drops events when too many come at once.
- macOS: Apple does not promise that the output of `eslogger` stays the same. Lines that are not understood are counted
  as missing.
- A file is read by the recorder a moment after the agent (on macOS and Windows some seconds, on a busy one longer), so one
  that is deleted at once has a name and no content, and one that was changed again has its later text, marked `later`.
- The first time that a version of a program is seen on Linux, it takes a moment (a quarter of a second for Codex) to find where it encrypts. What it sends
  before that gives the name only.
- A secret that was encrypted or cut in pieces by the agent before it was sent is not recognised.
- Which files hold secrets, and which programs sign in with each, is one list (`../crates/ls-secret-files`).
  A private key or a sign-in file is marked by its name. A `.env` or a file that often has no secret (`.npmrc`) is marked by
  what was found in its text, or by its name when the text was not seen.
  A secret in a file that neither looks like one nor has a known name is not marked. The programs that sign in with a file
  (`ssh` with a key, `npm` with `.npmrc`, an agent with its own) are not marked for reading it; the read itself is recorded.
- A copy of such a file in a folder for temporary files (`cp .env /tmp/x`, `cat .env > "$(mktemp)"`) is marked as well when it is
  read, also when it is gone a moment later: the row says `temporary`. A temporary file is marked only when a program put a
  secret file there while it was recorded, or when a key of a known form was seen in its text.
- Not marked, because tests are full of made-up secrets: a file that a program wrote itself and reads back, and a key in a file
  of a git clone in a folder for temporary files, as in the agent's own project. Both are marked when the secret was seen in
  another file before. So a real key that is only in the code of such a clone is not told.
- Which secrets such a file has is told in a row of its own (`left_secrets`): the name each has in the file it came from, that
  file, and the kind of key when its form says so. Never a value. A new secret of no known form that is written straight into a
  temporary file is not recognised, nor is one of a known form when the file was deleted before the recorder could read it.
- Where what is sent cannot be read (macOS and Windows), a row `may_send` names the files, the names of their secrets and the
  site when a program reaches another computer up to a minute after it read a secret file, when a program beside it in a pipe
  read it (`cat .env | curl -d @- ...`), or when it was started with a known secret (`curl -H "Bearer $(cat key)"`). It is
  told once for each file and site, and it is no proof: `agent-audit-core/src/maybe.rs` has the rule. Not told: this computer,
  name lookups, a sign-in that goes to its own service, and what the agent itself reads, which goes to its model. Missed: a
  secret that a program only has in its environment, and a connection that was open before the file was read.
- A read that was refused is seen on Linux, in both ways of watching. On macOS and Windows only when the agent has hooks and
  asked for the file by name in a tool call.
- The Locksmith app looks for keys left in files. When an agent installed it, those reads are not reported and one line says
  that it was the app. macOS only, where the system tells what code runs: it must run hardened, and be signed with the
  certificate whose fingerprint (`LOCKSMITH_APP_CERTIFICATE`, SHA-1) the recorder was built with. Built without one, it knows
  no app. An app started with a library to load (`DYLD_...`) is not known as the app. With System Integrity Protection off a
  debugger could still get into it, so there the line is no proof. What the app sends is looked at like that of any other
  program.
- Recording that ends at Quit (`after-quit stop`): an agent that makes another program press Quit in the app, such as one that
  may control the screen, is not told apart from the user. An agent that stays open keeps the recorder running after Quit.
  On Linux nothing signs the app. An app that has code from files that are not root's, sees other files than the computer's or
  is held by a debugger is refused, and an agent that gets its code into the app in another way is not noticed. Some graphics
  drivers put such code there too, and then the recorder goes on after Quit.
- What Locksmith's own hook (`smith hook`) refuses is marked as blocked on every system. The hook writes it to `blocked.jsonl`
  beside the tool calls: names only, and the agent could write there too, so it is a note and no proof.
- Session files were tried of the five agents in `tests/real-agents`. That of Cursor is read after samples of it, without the
  program: it says neither how a call ended nor, to the minute, when it was made. Those of Copilot, Kiro and Windsurf were not tried.
- Antigravity was tried as its command line (`agy` 1.6.7) on Linux with a stand-in for the model: 42 of 42 calls, six agents deep,
  by the hook and by the session file. Its app, its editor, macOS and Windows were not. It does not call the hook after a tool
  that it refused itself, such as a path that is not whole: the session file says how that ended. A command that it did not wait for has
  no end there, only in the hook.
- An agent that ran before the recorder: what it did before is not there. Its session file and its calls from then on are.
- Gemini CLI and Cline do not tell their model which conversation it is. Without hooks and without a session file their runs are
  not put together.
- A file in the agent's project that looks like a session is not read as one, unless it is in a hidden folder.
- OpenCode keeps the sessions of all its processes in one database. While two run, a call from there is in a recording only when
  that process is proven to have made it: its hook or its model told of the same id, or it alone did what the call asks.
- When the recorder is killed, what the agent did in the last moment is lost: about a second on Linux, and on macOS and Windows
  what the system had not handed over yet, some seconds on a busy computer and minutes on that small Mac. Its tool calls are not:
  the recorder that starts again reads those that are missing from the hooks' file and the agent's session.
- An agent that reads a file while it is being emptied and written anew: the read is recorded, without a text.
- Work an agent hands to another computer (a cloud sandbox, a remote shell) is seen as a connection only.

## Build and test

`cargo test` in this folder runs everything that needs no administrator rights, and `just agent-audit` also the format, the
lints for the three systems, the licences and the coverage. The Linux build needs `clang` and `libbpf-dev`.

These need a machine or virtual machine, as root (a privileged one; ordinary containers refuse the recorder):

- `tests/machine/linux.sh` records a pretend agent that does 33 different things and says which ones are missing.
  `macos.sh` does the same with 35 things on a Mac, and `score.py` counts the 26 of `agent-windows.c`.
- `tests/machine/encrypted.sh` reads the encrypted requests of curl, of programs in Go and, when it is given one, of Bun.
- `tests/machine/attacks.sh` has an agent try to hide, to reach what only root may read and to wear the recorder out.
- `tests/machine/start.sh` joins with a key, kills the recorder and copies the machine, with a server.
- `tests/machine/server.sh` has an agent change its own recordings while they are sent.

`tests/real-agents/day.sh` is the closest to a developer's computer: the recorder is on for the whole computer, and Claude
Code, Codex (with a model of today and one of before), Gemini CLI, OpenCode and Cline, the real programs from npm, work at the
same time, each in a project of its own. They read and change files, run tests, install, fetch a page and commit, and the project's
scripts also do what nobody asked for: read a cloud sign-in, change `.bashrc`, send, and leave a program behind. Only the
language model is ours (`model.py`, a script), so it needs no account and asks for the same each time. On Linux Codex asks it
over an encrypted connection, as it asks a real one. For every step it
compares three things: the conversation with the model, what the agent wrote in its own log, and the recording with the tool
call it is tied to. Then it takes the tool calls from each place alone. It fails when the recording misses something, or ties
it to the wrong call or to none. `views.py` compares, `shop.py` makes the project, `agents.py` starts each agent and
`recorder.py` the recorder.

It does so in each state that a computer can be in:

| State | |
|---|---|
| `day` | The recorder was on before the agents started |
| `elsewhere` | The settings and sessions of the agents are in a folder that the user chose, without our hooks |
| `silent` | The agents keep nothing of their session (only Claude Code and Codex can) |
| `before` | The agents ran before the recorder did |
| `crash` | The recorder is killed in the middle of the work, and its service starts it again |
| `resumed` | The agents go on with a session of before, whose old calls must not come again |
| `twins` | Each agent runs twice at once in the same project with the same commands |
| `hard` | One agent asks for the same command twice at once, the person runs the same program beside it, the agent uses a service that ran before, and somebody else runs a file later that the agent wrote |

`.github/workflows/agent-audit-machines.yml` runs `linux.sh`, `windows.sh`, `macos.sh`, `macos-service.sh` (the always-on
recorder), `after-quit.sh` (it ends at Quit and starts with the app) and `day.sh` on GitHub's Linux, Windows and four kinds of Mac, on each change here and once a week with the newest
agents. The comparison is in the summary of each run.

## Licence

Apache-2.0, except the kernel program in `crates/locksmith-agent-audit/bpf`: that is GPL-2.0
([its licence](crates/locksmith-agent-audit/bpf/LICENSE)), which Linux requires for the functions it uses. It is a separate
program that ours loads into the kernel, and they share data only through maps.

The reading of WebSocket messages and several test cases come from [AgentSight](https://github.com/eunomia-bpf/agentsight)
(MIT, [its licence](crates/agent-audit-core/LICENSE-agentsight)); [THIRD_PARTY.md](../THIRD_PARTY.md) names the files.
