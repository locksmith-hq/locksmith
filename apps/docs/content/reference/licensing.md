---
description: Which licence covers which part of Locksmith, and why a licence never stops you reaching your secrets.
nav: Licensing
---

# Licensing

| Part | Licence |
|---|---|
| The server: API and gateway (`services/`), and the console, sign-in theme and website (`apps/web`, `apps/keycloak-theme`, `apps/site`) | AGPL-3.0-only |
| Docker images, Compose files and Helm charts (`infra/`) | AGPL-3.0-only |
| Libraries, the `smith` CLI, connectors, SDKs and agent integrations (`crates/`, `packages/`, `integrations/`) | Apache-2.0, except the server's own `crates/ls-service` and `crates/ls-redis`, which are AGPL-3.0-only |
| This docs site, the desktop app and the design system (`apps/docs`, `apps/desktop`, `design-system/`) | Apache-2.0 |
| Third-party components | Their own licences, listed in `THIRD_PARTY.md` |

[`LICENSING.md`](https://github.com/locksmith-hq/locksmith/blob/main/LICENSING.md) in the repository has the full list.

Everything in the repository works without a licence key. On your own server, unlocking, reading, writing and exporting
your secrets never depends on a subscription, a bill or a licence check. In Locksmith Cloud,
[a renewal that is not paid](../get-started/plans.md#when-a-renewal-is-not-paid) stops writing until you pay;
unlocking, reading and exporting stay open.

Paid features are not in the open repository. They are built separately and plug in at defined places in the open
code, which works with nothing plugged in. On your own server they come in the
[Enterprise image with a licence](../self-hosting/enterprise.md); without one, or when it ends, that image works as the
free product. What each plan has: [Plans](../get-started/plans.md).
