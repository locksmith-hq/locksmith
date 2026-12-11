---
description: Where releases are published, how they are versioned and signed, and what is supported.
nav: Releases
---

# Releases

Releases are published on [GitHub](https://github.com/locksmith-hq/locksmith/releases). Each one has:

- the `smith` binaries for macOS (Apple silicon and Intel) and Linux (x86-64 and Arm);
- the server images, `ghcr.io/locksmith-hq/locksmith` and `ghcr.io/locksmith-hq/locksmith-keycloak`;
- a `compose.yaml` pinned to those images, and an `env.example`;
- `manifest.json` with the SHA-256 of every file, signed with minisign and cosign, an SBOM and build provenance.

The repository's `CHANGELOG.md` lists what changed in each release.

## Versions

Locksmith is pre-release. Releases are betas below 1.0, and are marked as pre-releases on GitHub.
The latest release is `0.1.0-beta.5`. Version 1.0 comes with the Team and Enterprise plans.

The images are tagged with the full version. A stable release (one without a suffix such as `-beta.4`) also moves its
minor, major and `latest` tags. Pin a full version in production.

## Supported versions

Locksmith is in public beta (v0.x). Only the latest published beta release is supported: the newest `v0.x.y-beta.N` on the [releases page](https://github.com/locksmith-hq/locksmith/releases) and its images. Older betas are not supported and fixes are not backported, so check that a problem still occurs on the latest beta (or on `main`) when you can.

| Version | Supported |
|---|---|
| Latest beta release | Yes |
| Older betas | No |
| Unreleased commits on `main` | Not a release, but reports are welcome: fixes land there first and ship in the next beta |

## Upgrading

- `smith`: `smith self update`.
- A self-hosted install: [Upgrade](../self-hosting/upgrade.md).
