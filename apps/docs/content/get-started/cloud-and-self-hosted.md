---
description: The ways to run Locksmith, what each needs from you, and what the plans add.
nav: Cloud and self-hosted
---

# Cloud and self-hosted

Locksmith runs in three places. The product is the same open-source core in each; what changes is who runs it.

| | On your machine | Self-hosted | Locksmith Cloud |
|---|---|---|---|
| What runs | `smith` and `locksmithd`, with a local vault | The console, API, gateway and sign-in, in Docker or on [Kubernetes](../self-hosting/kubernetes.md) | The same, run by us |
| Who it is for | One developer and their agents | A team or a company that runs its own services | A team that wants nothing to run |
| Who keeps it up | You | You: backups, upgrades, TLS | Us |
| Status | Beta | Beta | Not open yet |
| Start | [Install the CLI](install-the-cli.md) | [Install with Docker Compose](../self-hosting/quick-start.md) | [Join the waiting list](locksmith-cloud.md) |

## What is the same everywhere

- Secret values are sealed before they leave your browser or machine. The server stores only ciphertext.
- On a server, only the gateway opens a value, and only for whoever was given access to it.
- Unlock, export and read never depend on a plan, a bill or a licence check. Writing doesn't either on your own server;
  in Locksmith Cloud, [a renewal that is not paid](plans.md#when-a-renewal-is-not-paid) stops it until you pay.

## Plans

| Plan | What it is |
|---|---|
| Free | The whole open-source core, with no caps: secrets, the agent gateway, the console, the CLI and the audit log. That is the self-hosted product. In Locksmith Cloud, once it opens, Free is for three projects with three environments each and up to three users. |
| Team | Adds paid features for a growing team, such as groups, approvals from other users and [single sign-on (SSO)](../sign-in/single-sign-on.md). For Locksmith Cloud, once it opens. |
| Business | Everything in Team, and features for a company with a user directory: SCIM provisioning, custom roles, approval policies and [audit streaming](../self-hosting/audit-streaming.md). For Locksmith Cloud, once it opens. |
| Enterprise | Everything in Business, and features for a larger company, such as [linked workspaces](../users-and-access/linked-workspaces.md) and [automatic quarantine](../users-and-access/security-monitoring.md#automatic-quarantine). For Locksmith Cloud, once it opens, and for your own server with a [licence](../self-hosting/enterprise.md). |

[Plans](plans.md) lists every feature by plan, and the [pricing page](https://www.withlocksmith.com/pricing/) has
their limits. Prices are not published yet. Pages for a feature that needs a paid plan show the plan under their title.

> [!SELF-HOSTED]
> The self-hosted image is the free product. The Enterprise image adds every paid feature under a licence, those of Team
> and Business included; without a valid licence it works as Free.
