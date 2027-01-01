---
description: Put a project back as it was at an earlier moment, or bring back a deleted project, without losing anything.
nav: Point-in-time recovery
plans: [team, business, enterprise]
since: 0.2.0
---

# Point-in-time recovery

Point-in-time recovery puts a project back as it was at a moment you pick: secrets, values, environments, bindings and
syncs. Nothing is erased on the way. Every value you have now stays in the version history, and the restore is
recorded in the audit log, so a restore can itself be undone.

How far back you can go depends on the plan: 30 days on Team, 60 days on Business, 90 days on Enterprise (a contract can extend it to a
year). History is recorded on every plan, Free included, so an upgrade reaches back over the whole window at once.

## Restore one secret's version

On any plan, open a secret and choose **Restore** beside an older version. The older value comes back as a new version
on top, so reads, syncs and exports keep using the latest version, and no version is changed or removed.

## Restore a project to an earlier time

Open the project's **Secrets > History** tab. It lists what was added, changed, deleted and restored inside the
window. Choose **Restore project** and pick a time, or use **Restore to just before this** on a row.

Before anything changes, the window previews what a restore would do, grouped by secrets, environments, bindings,
syncs and access. Untick any line you want to leave as it is now. You can also narrow the restore to one environment.

- **Access is off unless you tick it.** User and agent access, project roles and production access are listed but
  not ticked. A removed user, a removed agent or access that has ended stays that way.
- **Never restored:** agents, sessions, tokens, share links, sign-in and connection credentials, members and the audit
  log itself.
- **Secrets whose changes need approval** are not touched. In an environment with
  [change approval](../users-and-access/change-approvals.md) on, their lines cannot be ticked.
- **Syncs are not run.** A restored sync takes effect at its next run, or when you run it.

A restore asks for a fresh [two-factor authentication](../sign-in/two-factor-authentication.md) code when you have
not entered one in the last 10 minutes. Workspace owners and admins and the project's admins can restore; restoring
a production environment also needs the right to give production access. Every restore notifies the workspace owners.

To undo a restore, use **Undo this restore** on its row in History.

## Restore into a new project

In the Restore window, choose **Restore into: A new project**. Locksmith makes a new project as the old one was at
that time, with its environments, secrets and values, and leaves the live project as it is. Bindings, syncs, access,
agents and share links are not copied. The new project counts against your plan's project limit.

## Bring back a deleted project

Owners and admins find **Deleted projects** at the top of the **Projects** page. It lists projects deleted inside the
window, with who deleted them. **Restore** brings a project back with the same ids, its environments, secrets, values
and bindings, from the latest moment it held the most secrets.

## How values come back

The server never reads a value during a restore. A deleted secret's versions come back as they were, still sealed to
the same secret. A value rolled back on a secret that still exists, or copied into a new project, is opened and sealed
again as a new version by the gateway, the only part of Locksmith that can open values.

> [!SELF-HOSTED]
> Restoring a value, one secret's version included, needs the API to reach the gateway: set
> `LOCKSMITH_GATEWAY_INTERNAL_URL` (or `LOCKSMITH_GATEWAY_URL`) and `LOCKSMITH_GATEWAY_SERVICE_TOKEN` (see the
> [Settings](../self-hosting/settings.md)); without them a restore answers that the server is not connected to a
> gateway. The compose bundle and the Helm chart set both. Project restores are part of the
> [Enterprise image](../self-hosting/enterprise.md), with the window from the licence, 90 days unless the licence names
> another. The gateway re-seals values on your install, so they never leave it. Keep your own
> [database backups](../self-hosting/backup.md) for disaster recovery.
