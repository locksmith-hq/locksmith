---
description: Where releases are published, how they are versioned and signed, and what is supported.
nav: Releases
---

# Releases

Releases are published on [GitHub](https://github.com/locksmith-hq/locksmith/releases). Each one has:

- the `smith` binaries, and from 0.2.0 `locksmithd` and `locksmith-mcp`, for macOS (Apple silicon and Intel) and Linux
  (x86-64 and Arm);
- from 0.1.1, the `locksmith-audit` binaries for the same platforms, to [check a copy of the audit
  log](../agent-gateway/audit-log.md#check-the-servers-copy);
- the server images, `ghcr.io/locksmith-hq/locksmith` and `ghcr.io/locksmith-hq/locksmith-keycloak`;
- a `compose.yaml` pinned to those images, and an `env.example`;
- from 0.1.0, the [Helm chart](../self-hosting/kubernetes.md), at `oci://ghcr.io/locksmith-hq/charts/locksmith`;
- `manifest.json` with the SHA-256 of every file, signed with minisign and cosign, an SBOM and build provenance;
- from 0.2.0, `SHA256SUMS.txt`, the same checksums in the usual format.

The release notes, also in the repository's `CHANGELOG.md`, list what changed. When they apply they start with
breaking changes and the steps to upgrade, a "Database migrations" section that says whether each new migration can
run while the server keeps working or needs a maintenance window, and a "Team and Enterprise" section for the paid plans.

## Versions

Locksmith is in beta. Releases are betas below 1.0 (`0.x.y`), and are marked as pre-releases on GitHub.
Versions follow semantic versioning, computed from the changes since the last release: a new feature bumps the
minor version and a fix the patch. Below 1.0 a breaking change bumps the minor version too, so read the
"Breaking changes" section of the changelog before you upgrade across a minor version.
The latest release is `0.1.1`. Version 1.0 comes with the Team and Enterprise plans.

The images are tagged with the full version. A release without a suffix (such as `-beta.4`) also moves its
minor, major and `latest` tags. Pin a full version in production. Two more channels are for trying what is coming:

| Tag | What it is |
|---|---|
| `0.2.0`, `0.2`, `0`, `latest` | A release |
| `rc` | The newest release candidate (`0.2.0-rc.1`), before its release. A server on a release is never offered one |
| `nightly` | Built from `main` every night. Not a release and not supported |

The `smith` command line follows the same rule: its stable channel takes releases without a suffix and its beta
channel takes every release (see [Install the CLI](../get-started/install-the-cli.md)).

No image gets a tag before a scan for known vulnerabilities passes: a critical one with a fix available stops it.

## Verify a release

Replace `VERSION` with the release, such as `0.2.0`.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing          # the files you downloaded
gh attestation verify oci://ghcr.io/locksmith-hq/locksmith:VERSION -R locksmith-hq/locksmith   # image provenance
cosign verify ghcr.io/locksmith-hq/locksmith:VERSION \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/locksmith-hq/locksmith/\.github/workflows/release\.yml@'
```

`SHA256SUMS.txt`, image provenance and the image SBOM are there from 0.2.0. For an older release, check `manifest.json` as
[Install the CLI](../get-started/install-the-cli.md#verify-the-download) shows.

## Supported versions

Only the latest published beta release is supported: the newest `v0.x.y` on the [releases page](https://github.com/locksmith-hq/locksmith/releases) and its images. Older betas are not supported and fixes are not backported, so check that a problem still occurs on the latest beta (or on `main`) when you can.

| Version | Supported |
|---|---|
| Latest beta release | Yes |
| Older betas | No |
| Unreleased commits on `main` | Not a release, but reports are welcome: fixes land there first and ship in the next beta |

## Upgrading

- `smith`: `smith self update`. From 0.1.1, run the [install script](../get-started/install-the-cli.md) again instead.
- A self-hosted install: [Upgrade](../self-hosting/upgrade.md).
