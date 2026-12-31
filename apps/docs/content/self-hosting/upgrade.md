---
description: Move a self-hosted install to a new release.
nav: Upgrade
runs: [self-hosted]
---

# Upgrade

Each release publishes both images and a `compose.yaml` pinned to them. On Kubernetes, see
[Kubernetes (Helm)](kubernetes.md#upgrade). The server applies database migrations when
it starts, so an upgrade is a pull and a restart.

1. [Back up](backup.md) the database and the `data` volume.
2. Read the release notes of every release between yours and the new one.
3. Download `compose.yaml` from the new release over the old one. It names the release's images and adds the services
   a new release needs. Keep your own changes in `.env` and `compose.override.yaml`. If `.env` sets
   `LOCKSMITH_VERSION`, change it to the new version (for example `LOCKSMITH_VERSION=0.1.1`) or remove it.
4. Pull and restart:

   ```sh
   docker compose pull
   docker compose up -d
   ```

5. Check that the services are healthy and see the version:

   ```sh
   docker compose ps
   docker compose exec locksmith locksmith version
   ```

The server migrates the database before it serves requests, and the gateway waits until the server is healthy. If a
migration fails, the server does not become healthy and its log repeats why (`docker compose logs locksmith` shows
`waiting for the database (migrations failed: ...)`). Restore your backup to go back to the old release.

## Notes for some upgrades

### From 0.1.x

Download the new `compose.yaml` too, not only the new version number: 0.2.0 adds Valkey, which keeps
agents' short-lived credentials across restarts. With the old file everything else works, but an agent that asks for a
short-lived credential gets `short_lived_unavailable`, until you replace the file and run `docker compose up -d`.
A setup of your own, without the compose file or the Helm chart, must run Valkey on the server's loopback or set
`LOCKSMITH_REDIS_URL` and `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL` (see [Settings](settings.md)). With the
[Enterprise image](enterprise.md#use-the-enterprise-image), change the image name in the new file too.

0.2.0 also makes two new keys in the `data` volume. Export the keys again after the upgrade if you keep a
[keys backup](backup.md#keys-backup).

The first start takes away the database logins that earlier releases left with development passwords from
Locksmith's source (`locksmith_owner`, `audit_verifier`). The compose bundle and the Helm chart do this by themselves.
If you run your own Postgres and the server stops with `still logs in with the development password`, run the
statement it prints as a superuser, then start again. If you set `DATABASE_URL` yourself with the development app
password, give `locksmith_app` a password of your own first. If you used `audit_verifier` for
`locksmith-audit verify --db` or `export`, turn its login back on with `locksmith audit-login on`. See
[Database roles](database-roles.md).

### To 0.1.0-beta.7 or later

Production secrets are no longer bound on their first use. When you upgrade from 0.1.0-beta.6 or earlier, a production
secret that an earlier version bound on its first use loses that binding (the upgrade keeps a copy of the removed
row). Agents then get `binding_required` for it, even to the right host. After the upgrade, open **Bindings**, check
that each production secret your agents use has a binding, and add the missing ones. Secrets bound when they were
saved, or by an owner or admin, keep their bindings.

## Know when a release is out

Owners and admins see a notice at the top of the console when a newer release is out, with a link to its release notes.
Dismissed, it stays hidden until the next release.

To know, the server reads the public list of Locksmith releases from GitHub (`api.github.com`) a few minutes after it
starts and then once a day. That request is an anonymous `GET` of a public page: it carries no install id, no
version, no counts and nothing from your data. The console never reaches the internet for it; it asks your server.
The server also writes one log line when it first sees a newer release.

To turn it off, set `LOCKSMITH_UPDATE_CHECK=0` on the `locksmith` service (in `compose.override.yaml`), or
`updateCheck: false` with Helm. Behind an egress proxy, set `HTTPS_PROXY` (and `NO_PROXY` if needed) on the `locksmith`
service: the update check uses it. An install that cannot reach GitHub keeps working: the console shows one line that it
could not check for updates. Watch the [releases page](https://github.com/locksmith-hq/locksmith/releases) instead.

## Pin the images by digest

`compose.yaml` names the images by version tag. Each release also lists both images by digest in its `images.txt`. To
run exactly those images, whatever the tag points to later, put the digests in a `compose.override.yaml` next to
`compose.yaml` (Compose reads it by itself), and change it with each upgrade:

```yaml
services:
  locksmith:
    image: ghcr.io/locksmith-hq/locksmith@sha256:<digest from images.txt>
  gateway:
    image: ghcr.io/locksmith-hq/locksmith@sha256:<digest from images.txt>
  keycloak:
    image: ghcr.io/locksmith-hq/locksmith-keycloak@sha256:<digest from images.txt>
```

To check what is running against the list instead:

```sh
docker image inspect --format '{{index .RepoDigests 0}}' \
  "$(docker compose images -q locksmith)" "$(docker compose images -q keycloak)"
```

## How upgrades are tested

Each release after the first is tested before it ships: an install made with the previous release is upgraded to the
new images with the steps above. The install keeps its database and `data` volume, the new server migrates the
database, the key files are unchanged, the owner signs in again, a secret saved before the upgrade opens with the same
value, and an invite sent before the upgrade still works. The test then starts the previous release again on the
upgraded database and checks that it refuses to start (when the new release changed the database).

## Never downgrade

A newer release may change the database in ways an older one cannot read. To go back, restore the backup you took
before the upgrade, with the `compose.yaml` and `.env` of the old release.
