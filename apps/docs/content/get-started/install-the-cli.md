---
description: Install smith, the Locksmith command line, on macOS or Linux and check that it works.
nav: Install the CLI
---

# Install the CLI

`smith` is the Locksmith command line. It runs commands with their secrets, starts agent sessions, sets up agents in
a repository and reads the audit log. It works on macOS and Linux.

Two more binaries come with it and live in the same folder: `locksmithd`, the local daemon `smith` starts for sessions,
and `locksmith-mcp`, the MCP server `smith init` sets your agents up with. The daemon only trusts the `smith` and
`locksmith-mcp` next to it, so keep the three together.

> [!IMPORTANT]
> Release 0.1.1 has `smith` only. The other two come from 0.2.0, and without them sessions, the local relays and the
> agents' local MCP server do not run. The install script says when a release lacks one.

## Install with one command

```sh
curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
```

The script picks your platform's binaries from the newest stable release, checks each SHA-256 against the release's
`manifest.json` and, when `minisign` is installed, the manifest's signature, then puts `smith`, `locksmithd` and
`locksmith-mcp` in `/usr/local/bin` (or `~/.local/bin`).

| Setting | What it does |
|---|---|
| `LOCKSMITH_CHANNEL` | `stable` (default): releases without a suffix, such as `0.1.1`. `beta`: also `-beta.N` and `-rc.N` |
| `LOCKSMITH_VERSION` | Pin a release, such as `0.1.1`. Wins over the channel |
| `LOCKSMITH_REQUIRE_SIGNATURE` | `1` refuses to install unless `minisign` checks the signature |
| `LOCKSMITH_BIN_DIR` | The folder to install into |

Without `minisign` the script warns that the signature is not checked: the SHA-256 comes from the same server as the
binary, so it only catches a broken download. Install `minisign` first, or set `LOCKSMITH_REQUIRE_SIGNATURE=1` to make
that an error.

```sh
curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | LOCKSMITH_CHANNEL=beta sh
```

## Download by hand

Each [release](https://github.com/locksmith-hq/locksmith/releases) has a `smith`, a `locksmithd` and a `locksmith-mcp`
binary per platform (0.1.1 has `smith` only, so the other two downloads answer `404` there). Put the three for yours in
one folder on your `PATH`.

```sh tab="macOS (Apple silicon)"
VERSION=0.1.1   # the latest release
for b in smith locksmithd locksmith-mcp; do
  curl -fLo "$b" "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/$b-aarch64-apple-darwin" &&
    chmod +x "$b" && sudo mv "$b" /usr/local/bin/
done
```

```sh tab="macOS (Intel)"
VERSION=0.1.1   # the latest release
for b in smith locksmithd locksmith-mcp; do
  curl -fLo "$b" "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/$b-x86_64-apple-darwin" &&
    chmod +x "$b" && sudo mv "$b" /usr/local/bin/
done
```

```sh tab="Linux (x86-64)"
VERSION=0.1.1   # the latest release
for b in smith locksmithd locksmith-mcp; do
  curl -fLo "$b" "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/$b-x86_64-unknown-linux-gnu" &&
    chmod +x "$b" && sudo mv "$b" /usr/local/bin/
done
```

```sh tab="Linux (Arm)"
VERSION=0.1.1   # the latest release
for b in smith locksmithd locksmith-mcp; do
  curl -fLo "$b" "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/$b-aarch64-unknown-linux-gnu" &&
    chmod +x "$b" && sudo mv "$b" /usr/local/bin/
done
```

## Verify the download

Every release is signed. Its `manifest.json` lists the SHA-256 of each binary (`smith` under `targets`, the others under
`files`) and is signed with minisign (and with cosign, keyless, from the release workflow). Check the signature, then
compare the binary's hash with the manifest:

```sh
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/manifest.json"
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/manifest.json.minisig"
minisign -V -P RWRHF9QxvmYFb0KYv/ldkbN0BBRHzQX+HtJGDNr7Du2wns/68KSuLuhd -m manifest.json -x manifest.json.minisig
shasum -a 256 /usr/local/bin/smith /usr/local/bin/locksmithd /usr/local/bin/locksmith-mcp   # must match manifest.json
```

`smith self update` makes the same checks by itself, and updates `locksmithd` and `locksmith-mcp` with `smith`. In 0.1.1
it updates only `smith`: to go from 0.1.1 to a newer release, run the install script again, which installs all three.

## Check it

```sh
smith --version
smith doctor
```

`smith doctor` checks that Locksmith is healthy on this machine and says what to fix. Add shell completion with
`smith completions <shell>` (for example `smith completions zsh`).

## Update

```sh
smith self update --check   # is there a newer verified release?
smith self update           # install it
```

From 0.2.0, `smith self update` stays on the channel of the version you run: a stable `smith` never updates to a beta,
and a beta updates to the newest beta or stable release. Once a beta has updated to a stable release it follows stable;
set `LOCKSMITH_CHANNEL=beta` to keep getting betas.

## Next

- [Connect an agent](connect-an-agent.md) to a repository with `smith init`.
- Run a command with its secrets: [Run with secrets](../secrets/run-with-secrets.md).
- Every command: [smith reference](../reference/cli.md).
