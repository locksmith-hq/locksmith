---
description: Delete your Locksmith account or a workspace, what stops at once, what the 30 days are for, and what is kept afterwards.
nav: Delete an account or workspace
since: 0.2.0
---

# Delete an account or workspace

Both work the same way: access ends at once, you have 30 days to change your mind, and then the data is erased.

## Delete your account

1. Open **User settings** and go to **Delete account** at the bottom.
2. Type your email address and choose **Delete account**.
3. Enter the [2FA](two-factor-authentication.md) code when Locksmith asks for one.

You are signed out on every device, and your agents, API keys and app connections stop. What happens to each
workspace depends on who else is in it:

| Your workspace | Result |
|---|---|
| It has other users, and another owner | You leave it. The others keep everything in it. |
| It has other users, and you are the only owner | You cannot delete your account yet. Make someone else an owner, or delete the workspace. Admins do not become owners by themselves. |
| Nobody else is in it | It is deleted with your account. |

An account that your company manages, through single sign-on or SCIM provisioning, is removed by your company's admin.

### Undo it

Sign in within 30 days and choose **Keep my account**. The workspaces that were deleted with it come back too. To
return to a workspace you left, ask for a new invite. Locksmith emails you when the account is deleted, a week before
it is erased, and once it is.

## Delete a workspace

Only an owner can. Open **Administration > Settings > General**. Under **Delete this workspace**, choose **Delete** and
the workspace's name, type the name, and enter the 2FA code. It may still hold secrets: the dialog says how many, so
[export](../reference/cli.md#export-a-workspace) what you need first.

Nobody can open the workspace from then on, and its agents stop. Every owner gets an email. For 30 days any owner can
bring it back with **Restore** under **User settings > Deleted workspaces**: its secrets, users and agents return as
they were. Invites that were open stay revoked.

## What is erased, and what is kept

After 30 days Locksmith erases the workspace's projects, secrets, agents, settings and history, or your name, email,
picture, devices and sign-in methods. That cannot be undone.

The audit log is kept, because it has to show what happened even afterwards. It names a deleted user by an internal id,
not by email.

## On your own server

- Your server's one workspace cannot be deleted, and its only owner makes someone else an owner before deleting their
  account.
- The server erases what is due once a day, whether or not you set `LOCKSMITH_PURGE_DELETED_AFTER_DAYS`.
- Database backups still hold erased data until you delete them. See [Backup and restore](../self-hosting/backup.md).
