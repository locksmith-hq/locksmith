---
description: Read your inbox, choose what reaches the owners, and send alerts to Slack or Microsoft Teams.
nav: Notifications
---

# Notifications

Locksmith tells you when something needs you, or when access to the workspace changes. No notification ever holds a
secret's value.

| Where | What it gets | Plan |
|---|---|---|
| Inbox | Every user's own notifications | Every plan |
| Email | The same events for the workspace's owners, and requests for the user who has to answer | Every plan |
| Slack and Microsoft Teams | The workspace's alerts, in channels you choose | Team, Business, Enterprise, in Locksmith Cloud |

## Read your inbox

Open **Notifications**. **Unread** holds what is new, **Needs action** what waits for you, and **Read** the rest. Open a
notification to see what happened and where it was sent.

## Choose what owners are told

Owners and admins open **Notifications > Rules**. For each event, tick **In-app** and **Email**.

- **Email alerts** turns all of these emails on or off.
- **Send a test email** sends one to you.

Some notifications have no rule and always go out, by inbox and email, because they are about access: a change of a
user's role, production access given, changed sign-in rules or single sign-on, and an API key that is about to end.
Nobody who can edit the rules can hide those.

> [!SELF-HOSTED]
> Email needs the [`SMTP_*` settings](../self-hosting/settings.md#email-optional). Without them, notifications stay in
> the inbox and the **Email** column is not shown.

## Slack and Microsoft Teams

Channels need the Team plan, in Locksmith Cloud once it opens. Owners and admins connect them.

1. Open **Notifications > Channels** and choose **Add channel**.
2. Choose **Add to Slack** or **Add to Microsoft Teams** and sign in in the window that opens. In Slack you pick the
   channel there. In Teams, you then add Locksmith to a team and pick the channel.
3. Under **Events**, choose what the channel gets:

   | Group | Examples |
   |---|---|
   | **Security** | Decoys used, agents paused or quarantined, role changes |
   | **Needs attention** | Failed syncs and rotations, expiring certificates |
   | **Requests** | Access and approvals that wait for an owner or admin |
   | **Activity** | Blocked calls, revoked sessions and grants |

4. Pick one **Project** or **All projects**. Clear **Show names** to leave out the names of secrets, agents and hosts.
5. Choose **Add channel**.

A workspace can have 10 channels. Locksmith can only post: it reads no messages. Users are named by display name, never
by email. A message links to the console, and nothing is approved from the chat.

Everyone in the channel reads the alerts, guests included.

A channel's menu has **Send test message**, **Pause**, **Reconnect** and **Remove**. When messages stop arriving, the
channel shows why, and owners and admins are told once.

> [!SELF-HOSTED]
> Slack and Microsoft Teams channels are not available on a self-hosted install yet. Notifications reach the inbox and
> email there.

## Send events to your own systems

- [Security webhooks](security-monitoring.md#webhooks) send security events, signed, to an address of yours.
- [Audit streaming](../self-hosting/audit-streaming.md) sends the whole audit log.

Both need the Enterprise plan.
