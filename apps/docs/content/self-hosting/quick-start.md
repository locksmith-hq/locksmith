---
description: Start Locksmith on one machine with Docker Compose and become its owner.
nav: Install with Docker Compose
runs: [self-hosted]
---

# Install with Docker Compose

Run Locksmith on one machine with Docker Compose. You need Docker with the Compose plugin (`docker compose version`
works) and about 2 GB of free memory.

The install has six containers:

| Service | Image | Port | What it does |
|---|---|---|---|
| `locksmith` | `ghcr.io/locksmith-hq/locksmith` | 8080 | The web console and the API (`locksmith serve api`) |
| `gateway` | `ghcr.io/locksmith-hq/locksmith` | 8081 | The gateway agents call, the only part that decrypts (`locksmith serve gateway`) |
| `keycloak` | `ghcr.io/locksmith-hq/locksmith-keycloak` | 8180 | Sign-in |
| `postgres` | `postgres` | none | The database, for Locksmith and for sign-in |
| `valkey` | `valkey/valkey` | none | Console sessions and agents' short-lived credentials, kept on its own volume so a restart or an upgrade keeps them. The server and the gateway reach it on `127.0.0.1` |
| `net` | `registry.k8s.io/pause` | 8080, 8081 | Does nothing: holds the network that `valkey`, `locksmith` and `gateway` share, and publishes their ports |

## Start Locksmith

1. Make an empty folder and download `compose.yaml` and `env.example` from a
   [release](https://github.com/locksmith-hq/locksmith/releases). The release's `compose.yaml` is pinned to that
   release's images.

   ```sh
   mkdir locksmith && cd locksmith
   VERSION=0.1.1   # the latest release
   curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/compose.yaml"
   curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/env.example"
   ```

   To check them, verify the release's signed `manifest.json` with [minisign](https://jedisct1.github.io/minisign/)
   and compare the files' SHA-256 with it (releases after v0.1.0-beta.4 list them):

   ```sh
   curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/manifest.json"
   curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/manifest.json.minisig"
   minisign -V -P RWRHF9QxvmYFb0KYv/ldkbN0BBRHzQX+HtJGDNr7Du2wns/68KSuLuhd -m manifest.json -x manifest.json.minisig
   for f in compose.yaml env.example; do
     grep -q "$(shasum -a 256 "$f" | cut -d ' ' -f 1)" manifest.json && echo "$f ok" || echo "$f DOES NOT MATCH"
   done
   ```

2. Copy `env.example` to `.env` and set `POSTGRES_PASSWORD` in it. Use letters and digits only: it goes into a URL.

   ```sh
   cp env.example .env
   sed -i.bak "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env && rm .env.bak
   chmod 600 .env
   ```

   `.env` holds the database password, and later the email server's password: keep it readable by its owner only,
   as `chmod 600` does.

   On a machine other than your own, decide its addresses now and set them in `.env` before the first start: see
   [Reverse proxy and TLS](reverse-proxy.md). `LOCKSMITH_URL` is the address your users open, such as
   `https://locksmith.example.internal`; invite, password reset and setup links start with it. While it is left on
   `localhost`, the install emails no links (the server's log says so at start), and owners copy links from the console
   instead.

3. Start it.

   ```sh
   docker compose up -d
   ```

   The first start takes a minute or two: sign-in needs 30 to 60 seconds to get ready, and the gateway waits until
   the server is healthy. `docker compose ps` shows every service as `healthy` or `running` when it is done.

4. Find the setup link in the server's log.

   ```sh
   docker compose logs locksmith | grep setup
   ```

   It looks like `http://localhost:8080/#/setup/<token>`.

5. Open the link and sign up. Whoever uses the link first becomes the owner of the install's one workspace, so open
   it yourself, straight away. The link works once.

## Invite your team

After the owner has signed up, Locksmith lets in invited users only. Invite a user from the console with their
email address, and send them the invite link it shows. The link proves the address, so Locksmith needs no mail
server. To have Locksmith email invites and notifications, set the `SMTP_*` settings (see
[Settings reference](settings.md#email-optional)).

## Connect agents with smith

Agents reach Locksmith through `smith`, the command line. It is not in the Docker images: download it on each machine
an agent runs on, from the same [release](https://github.com/locksmith-hq/locksmith/releases) as your
`compose.yaml`, and check its signature first. [Install the CLI](../get-started/install-the-cli.md) has the commands for
each platform. Then create an agent in the console (Agents, New agent): it shows the `smith login --agent` command with
this install's addresses filled in.

## Use internal services

The gateway calls only public addresses until you list your internal ones. To let agents use a Git server, an
internal API or an MCP server on your network, list them in `.env` and run `docker compose up -d`:

```sh
LOCKSMITH_INTERNAL_HOSTS=git.corp.example, 10.20.0.0/16
```

See [Internal services](internal-services.md) for what an entry can be and what stays blocked.

## Keys

On the first start the server makes the install's keys in the `data` volume (`/data/keys`). The log says so once:

```text
made new keys in /data/keys (...). Back this directory up with the database: without it no secret can be opened.
```

Without these keys no secret can be opened, and they cannot be made again. Back up the `data` volume together with
the database: see [Backup and restore](backup.md).

## Change a setting

Most settings go in `.env`; then run `docker compose up -d` again. Settings the compose file does not pass on go in
a `compose.override.yaml` next to it, which Docker Compose reads by itself:

```yaml
services:
  locksmith:
    environment:
      SMTP_HOST: smtp.example.com
      SMTP_PORT: "587"
      SMTP_FROM: Locksmith <locksmith@example.com>
```

Every setting is in the [Settings reference](settings.md).

## Stop or remove it

- `docker compose stop` stops the containers and keeps everything.
- `docker compose down` removes the containers and keeps the volumes, so `docker compose up -d` brings the same
  install back.
- `docker compose down -v` also deletes the volumes: the database and the keys. Everything stored is gone for good.
