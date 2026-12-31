---
description: Run Locksmith on your own server with Docker. What you run, what you need, and what you look after.
nav: Overview
runs: [self-hosted]
---

# Self-hosting

Run the whole of Locksmith, console, API, gateway and sign-in, on a server of your own with one Docker Compose bundle.
Each release publishes the images to `ghcr.io/locksmith-hq` and a `compose.yaml` pinned to them.

## What you run

| Service | Image | What it does |
|---|---|---|
| `locksmith` | `ghcr.io/locksmith-hq/locksmith` | The web console and the API |
| `gateway` | `ghcr.io/locksmith-hq/locksmith` | The gateway agents call, the only part that decrypts |
| `keycloak` | `ghcr.io/locksmith-hq/locksmith-keycloak` | Sign-in |
| `postgres` | `postgres` | The database |
| `valkey` | `valkey/valkey` | From 0.2.0: agents' short-lived credentials, kept across restarts |

One install holds one workspace. The first user to open the setup link becomes its owner; everyone else joins by
invite. A [Helm chart](kubernetes.md), published with each release, runs the same services on Kubernetes.

## What you need

- Docker with the Compose plugin, and about 2 GB of free memory.
- For anything but `localhost`: a domain and a reverse proxy that serves https.
- Optional: an SMTP server, for invites and two-factor authentication (2FA) codes by email.

## What you look after

> [!IMPORTANT]
> The keys are made on first start in the `data` volume. Back it up together with the database: without it no secret
> can be opened.

- [Backups](backup.md) of the database and the `data` volume.
- [Upgrades](upgrade.md): a pull and a restart; the server migrates the database.
- [TLS and your addresses](reverse-proxy.md).
- [Observability](observability.md): logs, traces and metrics over OpenTelemetry, and alerts on critical flows.

## Start

[Install with Docker Compose](quick-start.md) takes a few minutes.
