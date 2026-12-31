---
description: Give each team or subsidiary a workspace of its own on your company's contract.
nav: Linked workspaces
plans: [enterprise]
runs: [cloud]
---

# Linked workspaces

A linked workspace is a workspace of its own, with its own projects, users, agents and audit log, on the contract of
your company's **main workspace**. Use one for a team or a subsidiary that runs its own secrets.

Linked workspaces are for Locksmith Cloud. A self-hosted install has one workspace.

## What the main workspace sees and does

| | Main workspace |
|---|---|
| Users with their roles, and counts of projects, secrets, agents and requests | Sees them |
| The audit log | Reads it. The linked workspace's log records that it did |
| Projects, secrets and agents | Can't open them, unless a user is invited there |
| Suspend, unlink, appoint an owner | Its owners can |

Owners of the main workspace make the changes below, and each one asks for a [2FA
code](../sign-in/two-factor-authentication.md). Its admins can look.

## Add a linked workspace

1. In the main workspace, open **Administration > Linked workspaces** and choose **New linked workspace**.
2. Enter its name and the email address of its first owner.
3. The owner gets a link that works once, for 7 days. The workspace is **Pending** until they join.

You are not a user of the new workspace. Its owner decides who joins.

## Link a workspace that exists

1. Ask an owner of that workspace for its **Workspace ID**. They find it under **Administration > Linked workspaces**.
2. In the main workspace, choose **Link existing**, enter the ID and choose **Send request**.
3. An owner there reads what your company will see, then chooses **Link workspace** or declines, within 7 days.

Nothing is shared before they agree. A linked workspace can't have linked workspaces of its own.

## Share sign-in

- **Apply sign-in rules to linked workspaces:** the main workspace's sign-in methods, required single sign-on, 2FA and
  IP allowlist also hold there. A linked workspace can be stricter, never looser.
- **Directory groups:** on a linked workspace's page, **Choose groups** makes the users of those groups of your
  company's directory members there. They leave when they leave the group.
- **Own identity provider:** lets the linked workspace set up single sign-on and provisioning of its own. Yours works
  there either way.

## Suspend a linked workspace

On its page, choose **Suspend workspace**. Its agents stop and nobody can change anything in it, at once. Its users can
still sign in, read, unlock and export. Only an owner of the main workspace can choose **End suspension**.

## Appoint an owner

When nobody can run a linked workspace, such as after its last owner left, choose **Appoint an owner**. You give a
reason, which both audit logs keep, and its owners and admins are told.

## Unlink a workspace

Choose **Unlink workspace** on its page. It keeps everything it has and stops
sharing your plan. You stop seeing it at once, and your sign-in rules and single sign-on stop working there.

An owner of a linked workspace can ask for this. An owner of the main workspace decides.
