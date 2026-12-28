# Agent Audit

`locksmith-agent-audit` writes down what AI agents do on a computer: every program, file change, file read and network
connection, whatever framework the agent is built with, and which of the agent's own tool calls each one belongs to.
The recordings stay on the computer. A Locksmith server that keeps recordings, hosted or on your own machines, can hold a copy
that the agent cannot change.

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
sudo locksmith-agent-audit connect URL      # also keep recordings on the server
sudo locksmith-agent-audit check            # whether the file was changed or cut off
```

On Linux and macOS `install` also sets up the agents that take settings for the whole computer (Claude Code, Codex,
Gemini CLI, Cursor, Copilot, OpenCode), and Cline for each person who uses it, so their tool calls are recorded with
nothing to do for the person. Other agents, a person who starts with Cline later, and everybody on Windows need
`locksmith-agent-audit hooks install AGENT`. Without it everything is still recorded, but not tied to a tool call.
`hooks list` names the nine agents that have hooks.

An app can ship this program and turn it on with one question for the administrator's password: `setup URL --token-from
FILE` connects and installs, `install --disconnect` installs without a server. `update` replaces the installed program and keeps its settings. On macOS `status` also says
when Full Disk Access is missing (`"state": "needs_access"`); launchd starts it again every few seconds, so recording
begins by itself once it is allowed. There the program is inside a small app,
`/Library/PrivilegedHelperTools/Locksmith.app`, so that System Settings shows Locksmith and its icon; `update` moves a
recorder from before that app into it, and Full Disk Access is then asked for once more.

While it records, each user can read their own recordings, and nobody else's, from a socket (`src/local.rs`):
`/run/locksmith-agent-audit/recordings.sock` on Linux, `/var/run/locksmith-agent-audit.sock` on macOS. The system says who
asks. An app can read them there. An agent runs as the user, so it can read them too, but not change them.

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
| ARM | Builds; never run |
| Sandboxes without administrator rights or a kernel of their own (gVisor, plain containers) | Not possible: `start` says so |

## Tested so far (2026-12-25)

| | |
|---|---|
| Linux | 33 of 33 actions of a pretend agent on kernels 6.8 and 7.0, with Codex, Gemini CLI and Cline, and 78,000 events in a burst without a loss. A build of many small files took 4% to 9% longer. The systemd service was turned on, recorded an agent that started by itself (33 of 33), came back 2 seconds after it was killed, and was turned off again with the recordings kept |
| Linux, real agents | A clean Ubuntu 24.04 machine, set up only with `install` and `connect`. Claude Code, Codex, OpenCode and Cline did real work with a language model that ran beside it: every action in the recording and on the server, none lost. 40 of 40 connections had the right name |
| Linux, heavy work | 241,966 rows in two agent runs with none lost and at most 160 MB of memory. Programs that only read and write small files, one after the other, took 13% longer |
| Linux, when things go wrong | No network for 15 seconds, a full disk for 20 and a restart of the computer during an agent's work: none lost before the restart, everything sent, and recording again by itself |
| Linux, contents | A pretend agent that was tricked sent the same credentials four ways over encrypted connections (curl, curl in base64, Python, Node): each was recorded with the site's name, the text without the secret, and the file the secret came from |
| Linux, agents without symbols | The two functions that encrypt were found in all 15 programs tried: Claude Code, OpenCode, Cline and Bun, from 2024 to 2026, 10 for Intel and 5 for ARM (those only as files). A real Claude Code turn on the installed service: every request to its model and every answer, with the key taken out |
| macOS | Our reader on what GitHub's own Macs reported, macOS 15 (Intel and Apple) and macOS 26 (Apple): every event and packet understood. `tests/machine/macos.sh` runs the recorder itself; it has not run yet |
| Windows | Windows Server 2022 in a virtual machine: 26 of 26 actions of a pretend agent with the always-on recorder and 25 of 26 with `run`, no loss. The missing one: only the first 512 characters of a very long command are kept when the program ends at once |
| The copy on the server | Linux, against the real API: an agent with administrator rights stopped the recorder and rewrote one recording with every link right (`check` finds nothing), and deleted another. The server kept both as they were and marked them; the one left alone is not marked |
| False alarms | An ordinary hour of work (git, a C build, Python tests, npm, a small web server) with `look` and no hooks: nothing about its own work. A whole Codex run gave 155 lines before, most about its own folder, and gives 2 now |

## How it works

| | Where the events come from | Needs |
|---|---|---|
| Linux | our own kernel program (`bpf/agent-audit.bpf.c`), attached where the kernel does the work | kernel 5.17 or newer; in a sandbox whose kernel does not let its functions be watched, the system calls (see Limits) |
| macOS | `eslogger` and `tcpdump`, which come with macOS | macOS 13, Full Disk Access |
| Windows | Windows' own event tracing | Windows 10 or newer |
| Agents | their hooks, `locksmith-agent-audit hook` | one `hooks install` for each agent |

- `crates/agent-audit-core` has no platform code: reading events, removing secrets, the file format, and working back from
  a result. Another program can use it as a library.
- `crates/locksmith-agent-audit` is the program: `linux.rs`, `macos.rs` and `windows.rs` collect; `whole.rs` picks an
  agent's events out of those of the whole computer; `read.rs` shows them; `send.rs` sends the copy. `beside.rs` is where
  another program that is built on this one adds commands of its own. The program here adds none.

An agent is followed through everything it starts, also after the agent itself ended. When a program outside that tree
(a scheduled job, a service) starts to run or read a file that the agent wrote, it is followed too and marked.

## What is kept

One file per run of an agent, a JSON object per line, in `/var/lib/locksmith/recordings` (Linux), `/Library/Application
Support/Locksmith/recordings` (macOS) or `C:\ProgramData\Locksmith\recordings` (Windows). It has the folder the
agent was started in, names, commands and
addresses, and the beginning (2,000 characters) of what files and connections held, without secrets. Each line carries a
SHA-256 of itself and the line before, so a change shows, but somebody with administrator rights could write the whole
file anew: only the copy on the server proves more.

Secrets are taken out in memory, before anything is written: everything that looks like one, and every value of a file
made for them (`.env`, `~/.aws/credentials`, a private key). The recorder remembers those values while the agent runs,
never on disk, and takes them out of every later command, name and text. When one of them is in what the agent sends, as
it is or in base64, the recording says "sent, with a secret from" that file, and `look` shows it first.

| | Linux | macOS | Windows |
|---|---|---|---|
| Name of the other side | name lookups, TLS hello, web requests | the same | name lookups |
| What was sent and received, not encrypted | up to 1 MB sent, 64 KB received per connection | the first packet of a web request | no |
| What was sent and received, encrypted | programs that use OpenSSL or GnuTLS (curl, Python, Node, git), programs in Go 1.18 or newer (gh, kubectl, terraform), and agents built with Bun (Claude Code, OpenCode, Cline). Each question and each answer up to 1 MB and 64 KB | name only | name only |
| Files read and saved | the first 64 KB, not of the system or of packages | the same | the same |

Web requests in HTTP/2 are kept as text, one entry for each request and each answer. Other programs with their own
encryption (most written in Rust, such as Codex) give the name only. `--names-only` turns contents off.
The always-on recorder deletes finished recordings after 30 days, and the oldest when all take more than 2 GB (`--days`,
`--megabytes`).

Hooks run as the person and write tool calls in the person's own folder. The recorder adds them to the recording as they
come. An agent could write there, so a tool call is what the agent *said*; the rest of the recording is what it did.

## The copy on the server

`sudo locksmith-agent-audit connect https://SERVER` asks for the token that `POST /v1/recorders` of the API gave this
computer, and from then on sends every new recording while the agent works: new lines about every two seconds, and
what is left when the computer is online again. `status` says when something last arrived, or why nothing does.
Recordings from before are not sent. `disconnect` ends it.
A part that does not get through because a proxy or security program on the way refuses it (a 403 that is not Locksmith's)
holds back only its own recording. It is tried again, at most every five minutes, and `status` says so.

The server part is a paid feature and is not in this repository; the recorder works without it. The server only adds
lines, and only ones that follow what it has.
A recording that was changed, cut or deleted on the computer stays there as it was, is marked, and is written to the
audit log. The recorder goes on in a new recording at once, so what the agent does next arrives too. The token can add
lines and ask how many arrived, nothing else. It is in `server.conf` in the folder of the recordings; the system's own
`curl` sends. On Linux the service has no network at all until it is connected.

The server deletes a recording 90 days after its newest line. A computer that has not called for a week is marked, and the owners and
admins get an alert; the recorder calls once a day also when no agent works.

## Limits

- Whoever has administrator rights can stop the recorder. The recording then has no end line, and `check` says so. With
  the copy on the server, what arrived before that stays; the last seconds and everything after are not recorded.
- In a cloud sandbox the agent usually has administrator rights itself. The copy on the server is then what counts.
- Where only system calls can be watched (such as Claude Code on the web), what a program does through `io_uring` or with
  32-bit calls is not seen; the use of `io_uring` is reported as missing events. In that sandbox 29 of the 33 actions were
  recorded: three were `io_uring`, and IPv6 did not exist there.
- When events come faster than they can be read, the recording says how many are missing. The same when the disk is full
  for so long that 16 MB of a recording wait in memory.
- One copy at a time records every agent of a computer; a second `watch` is refused.
- Windows: a file is reported when it is read or written, not when it is only opened. A command of more than 500
  characters is cut off, with a mark, when its program ended at once.
- macOS: Apple does not promise that the output of `eslogger` stays the same. Lines that are not understood are counted
  as missing.
- A file is read by the recorder a moment after the agent, so one that is deleted at once has a name and no content.
- A secret that was encrypted or cut in pieces by the agent before it was sent is not recognised.
- Which files hold secrets, and which programs sign in with each, is one list (`../crates/ls-secret-files`).
  A private key or a sign-in file is marked by its name. A `.env` or a file that often has no secret (`.npmrc`) is marked by
  what was found in its text, or by its name when the text was not seen.
  A secret in a file that neither looks like one nor has a known name is not marked. The programs that sign in with a file
  (`ssh` with a key, `npm` with `.npmrc`, an agent with its own) are not marked for reading it; the read itself is recorded.
- A read that was refused is seen on Linux, in both ways of watching. On macOS and Windows only when the agent has hooks and
  asked for the file by name in a tool call.
- What Locksmith's own hook (`smith hook`) refuses is marked as blocked on every system. The hook writes it to `blocked.jsonl`
  beside the tool calls: names only, and the agent could write there too, so it is a note and no proof.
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
language model is ours (`model.py`, a script), so it needs no account and asks for the same each time. For every step it
compares three things: the conversation with the model, what the agent wrote in its own log, and the recording with the tool
call it is tied to. It fails when the recording misses one.

`.github/workflows/agent-audit-machines.yml` runs `linux.sh`, `windows.sh`, `macos.sh`, `macos-service.sh` (the always-on
recorder) and `day.sh` on GitHub's Linux, Windows and four kinds of Mac, on each change here and once a week with the newest
agents. The comparison is in the summary of each run.

## Licence

Apache-2.0, except the kernel program `crates/locksmith-agent-audit/bpf/agent-audit.bpf.c`: that is GPL-2.0
([its licence](crates/locksmith-agent-audit/bpf/LICENSE)), which Linux requires for the functions it uses. It is a separate
program that ours loads into the kernel, and they share data only through maps.
