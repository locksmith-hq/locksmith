---
description: The ways to run Locksmith, what each needs from you, and what the plans add.
nav: Cloud and self-hosted
---

# Cloud and self-hosted

Locksmith runs in three places. The product is the same open-source core in each; what changes is who runs it.

| | On your machine | Self-hosted | Locksmith Cloud |
|---|---|---|---|
| What runs | `smith` and `locksmithd`, with a local vault | The console, API, gateway and sign-in, in Docker | The same, run by us |
| Who it is for | One developer and their agents | A team or a company that runs its own services | A team that wants nothing to run |
| Who keeps it up | You | You: backups, upgrades, TLS | Us |
| Status | Beta | Beta | Not open yet |
| Start | [Install the CLI](install-the-cli.md) | [Install with Docker Compose](../self-hosting/quick-start.md) | [Join the waiting list](locksmith-cloud.md) |

## What is the same everywhere

- Secret values are sealed before they leave your browser or machine. The server stores only ciphertext.
- Only the gateway decrypts, and only to make a call an agent was granted.
- Unlock, export, read and write never depend on a plan, a bill or a licence check.

## Plans

| Plan | What it is |
|---|---|
| Free | The whole open-source core, with no caps: secrets, the agent gateway, the console, the CLI and the audit log. That is the self-hosted product. In Locksmith Cloud, once it opens, Free is for one project with two environments (development and production) and up to three users. |
| Team and Enterprise | Paid features on top of Free, such as [single sign-on (SSO)](../sign-in/single-sign-on.md) and [audit streaming](../self-hosting/audit-streaming.md). Self-hosted, they come in the [Enterprise image with a licence](../self-hosting/enterprise.md). In Locksmith Cloud, they come once it opens. Prices are not published yet. |

Pages for a feature that needs a paid plan show the plan under their title.

> [!SELF-HOSTED]
> The self-hosted image is the free product. A paid self-hosted image adds the Team and Enterprise features under a
> licence; without a valid licence it keeps working as Free.
