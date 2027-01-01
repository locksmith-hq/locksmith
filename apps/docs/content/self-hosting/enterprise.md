---
description: Run the Enterprise image, add a licence, see which features it turns on, read its seats and dates, and send usage.
nav: Enterprise licence
plans: [enterprise]
runs: [self-hosted]
---

# Enterprise licence

The Enterprise features of a self-hosted install come in a second image, `ghcr.io/locksmith-hq/locksmith-ee`. It has
the same commands, settings and data as `ghcr.io/locksmith-hq/locksmith`, so you can move between the two with the
same volumes and `.env`. Without a licence it runs exactly like the free image.

A licence never stops unlocking, reading or exporting a secret. When one ends, only the Enterprise features go.

## Use the Enterprise image

In `compose.yaml`, change the image name in the `x-locksmith` block from `locksmith` to `locksmith-ee` and keep the
version after it. This does it, then pulls and starts again:

```sh
sed -i.bak 's#locksmith-hq/locksmith:#locksmith-hq/locksmith-ee:#' compose.yaml && rm compose.yaml.bak
docker compose pull
docker compose up -d
```

The server and the gateway both use it. Sign-in keeps its own image. The Enterprise image of a release has the same
version as the free one. When you [upgrade](upgrade.md), change the name again in the new `compose.yaml`.

With Helm, set `image.repository` to `ghcr.io/locksmith-hq/locksmith-ee` and run `helm upgrade`.

## Add the licence

You receive the licence as a file. Add it in either of two ways:

- **In the console.** Sign in as the workspace owner and open **Administration > Licence**. Paste the file or
  choose it, then **Add licence**. It is checked, kept in the `data` volume, and takes effect at once.
- **As a mounted file.** Put the file next to `compose.yaml` and add a `compose.override.yaml`:

  ```yaml
  services:
    locksmith:
      volumes: ["./locksmith.lic:/run/locksmith.lic:ro"]
      environment:
        LOCKSMITH_LICENSE_FILE: /run/locksmith.lic
  ```

  Then run `docker compose up -d`.

An install with both runs on the licence that is valid now; when both are, on the one issued last.

To renew, add the new licence the same way. One that starts later can be added ahead: it takes over on its first day. A
licence that ends before the one in use is not added unless you confirm it, so an old file cannot take the place of a
renewal by mistake.

## Features a licence turns on

A licence names its features, and the licence page lists them. These work on a self-hosted install. Apart from the two
exceptions below the table, a feature that needs the Team, Business or Enterprise plan on Locksmith Cloud comes with the
Enterprise licence here.

| Feature | From |
|---|---|
| [Single sign-on (SSO)](../sign-in/single-sign-on.md) | 0.1.1 |
| [SCIM provisioning](../sign-in/single-sign-on.md#scim-provisioning) | 0.1.1 |
| [Groups and project roles](../users-and-access/groups.md) | 0.1.1 |
| [Audit streaming](audit-streaming.md) | 0.1.1 |
| [MCP server requests and approvals](../agent-gateway/mcp-servers.md) | 0.1.1 |
| [Security watch and security response](../users-and-access/security-monitoring.md) | 0.1.1 |
| [Certificate expiry alerts](certificates.md#expiry-alerts-team) and [outside roots](certificates.md#outside-roots-enterprise) | 0.1.1 |
| [Custom roles](../users-and-access/custom-roles.md) | 0.2.0 |
| [Approvals from other users and approval policies](../users-and-access/change-approvals.md) | 0.2.0 |
| [IP allowlist](../sign-in/ip-allowlist.md) | 0.2.0 |
| [Secret rotation](../secrets/secret-rotation.md) | 0.2.0 |
| [Dynamic secrets](../secrets/dynamic-secrets.md) | 0.2.0 |
| [Point-in-time recovery](../secrets/point-in-time-recovery.md) | 0.2.0 |
| [App access limits and change approvals](../get-started/authorize-an-app.md) | 0.2.0 |

Two features are not for self-hosted installs:

- [Linked workspaces](../users-and-access/linked-workspaces.md) are for Locksmith Cloud only, because an install holds one
  workspace.
- Slack and Microsoft Teams [notifications](../users-and-access/notifications.md) are not set up in the Enterprise image
  yet. Notifications reach the inbox and email.

### Settings some features need

Set these in `.env` or `compose.override.yaml`. The other features need only the licence.

| Feature | Setting |
|---|---|
| Single sign-on | `LOCKSMITH_SSO_ADMIN_CLIENT_SECRET`, see [Turn it on](../sign-in/single-sign-on.md#1-turn-it-on) |
| Signed audit batches, and security webhooks | `LOCKSMITH_SECURITY_HOOK_SEED`, see [Give the install a signing key](audit-streaming.md#1-give-the-install-a-signing-key) |
| Security webhooks to an internal address | `LOCKSMITH_INTERNAL_HOSTS` on the `locksmith` service, see [Security webhooks](internal-services.md#security-webhooks) |
| `psql` access to dynamic secrets | `LOCKSMITH_GATEWAY_PG_LISTEN` and its certificate, see [Dynamic secrets](../secrets/dynamic-secrets.md) |

## Seats

A licence covers a number of seats. Users and open invites both count. The install lets 10% more in (rounded up)
before it refuses new invites, so a short overlap while people join and leave never locks anyone out. Users already in
the workspace always keep working.

The licence page shows the seats in use, the seats bought and the room the margin gives.

## Dates

| State | What happens |
|---|---|
| Active | Every Enterprise feature works |
| Expires soon | From 30 days before the end, owners and admins see a notice above every page, which they can hide for a week |
| Grace | For 14 days after the end, the features still work and the notice turns red |
| Expired | After the grace, the install runs as Free. Nothing is deleted, and a new licence brings everything back |

From 0.2.0, an install that sends email also writes to owners and admins once when the licence is about to end and once
when it has ended. A renewal added ahead stops the notices and the emails.

## Usage

The install counts its seats once a day.

- **Online licence:** the install sends the counts to Locksmith. If your contract allows it, set
  `LOCKSMITH_LICENSE_USAGE: "off"` on the `locksmith` service in `compose.override.yaml` to stop it.
- **Offline licence:** open the licence page and choose **Export usage**, then send the file to Locksmith when asked.

A report holds the licence id, an id for the install, the seat counts, the version and the time: no names, emails or
secrets.
