---
description: Where releases are published, how they are versioned and signed, and what is supported.
nav: Releases
---

# Releases

Releases are published on [GitHub](https://github.com/locksmith-hq/locksmith/releases). Each one has:

- the `smith` binaries for macOS (Apple silicon and Intel) and Linux (x86-64 and Arm);
- from 0.1.1, the `locksmith-audit` binaries for the same platforms, to [check a copy of the audit log](../agent-gateway/audit-log.md#check-the-servers-copy);
- the server images, `ghcr.io/locksmith-hq/locksmith` and `ghcr.io/locksmith-hq/locksmith-keycloak`;
- a `compose.yaml` pinned to those images, and an `env.example`;
- `manifest.json` with the SHA-256 of every file, signed with minisign and cosign, an SBOM and build provenance.

The repository's `CHANGELOG.md` lists what changed in each release.

## Versions

Locksmith is in beta. Releases are betas below 1.0 (`0.x.y`), and are marked as pre-releases on GitHub.
Versions follow semantic versioning, computed from the changes since the last release: a new feature bumps the
minor version and a fix the patch. Below 1.0 a breaking change bumps the minor version too, so read the
"Breaking changes" section of the changelog before you upgrade across a minor version.
The latest release is `0.1.0`. Version 1.0 comes with the Team and Enterprise plans.

The images are tagged with the full version. A release without a suffix (such as `-beta.4`) also moves its
minor, major and `latest` tags. Pin a full version in production.

## Supported versions

Only the latest published beta release is supported: the newest `v0.x.y` on the [releases page](https://github.com/locksmith-hq/locksmith/releases) and its images. Older betas are not supported and fixes are not backported, so check that a problem still occurs on the latest beta (or on `main`) when you can.

| Version | Supported |
|---|---|
| Latest beta release | Yes |
| Older betas | No |
| Unreleased commits on `main` | Not a release, but reports are welcome: fixes land there first and ship in the next beta |

## Upgrading

- `smith`: `smith self update`.
- A self-hosted install: [Upgrade](../self-hosting/upgrade.md).
