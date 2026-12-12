---
description: Install smith, the Locksmith command line, on macOS or Linux and check that it works.
nav: Install the CLI
---

# Install the CLI

`smith` is the Locksmith command line. It runs commands with their secrets, starts agent sessions, sets up agents in
a repository and reads the audit log. It works on macOS and Linux.

## Install with one command

```sh
curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
```

The script picks your platform's binary from the newest release (betas included), checks its SHA-256 against the
release's `manifest.json` and, when `minisign` is installed, the manifest's signature, then puts `smith` in
`/usr/local/bin` (or `~/.local/bin`). Set `LOCKSMITH_VERSION` to pin a release and `LOCKSMITH_BIN_DIR` to choose the
folder.

## Download by hand

Each [release](https://github.com/locksmith-hq/locksmith/releases) has a `smith` binary per platform. Pick yours,
download it and put it on your `PATH`.

```sh tab="macOS (Apple silicon)"
VERSION=0.1.0-beta.7   # the latest release
curl -fLo smith "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/smith-aarch64-apple-darwin"
chmod +x smith && sudo mv smith /usr/local/bin/
```

```sh tab="macOS (Intel)"
VERSION=0.1.0-beta.7   # the latest release
curl -fLo smith "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/smith-x86_64-apple-darwin"
chmod +x smith && sudo mv smith /usr/local/bin/
```

```sh tab="Linux (x86-64)"
VERSION=0.1.0-beta.7   # the latest release
curl -fLo smith "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/smith-x86_64-unknown-linux-gnu"
chmod +x smith && sudo mv smith /usr/local/bin/
```

```sh tab="Linux (Arm)"
VERSION=0.1.0-beta.7   # the latest release
curl -fLo smith "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/smith-aarch64-unknown-linux-gnu"
chmod +x smith && sudo mv smith /usr/local/bin/
```

## Verify the download

Every release is signed. Its `manifest.json` lists the SHA-256 of each binary and is signed with minisign (and with
cosign, keyless, from the release workflow). Check the signature, then compare the binary's hash with the manifest:

```sh
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/manifest.json"
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/manifest.json.minisig"
minisign -V -P RWRHF9QxvmYFb0KYv/ldkbN0BBRHzQX+HtJGDNr7Du2wns/68KSuLuhd -m manifest.json -x manifest.json.minisig
shasum -a 256 /usr/local/bin/smith   # must equal the sha256 of your platform in manifest.json
```

`smith self update` makes the same checks by itself.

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

## Next

- [Connect an agent](connect-an-agent.md) to a repository with `smith init`.
- Run a command with its secrets: [Run with secrets](../secrets/run-with-secrets.md).
- Every command: [smith reference](../reference/cli.md).
