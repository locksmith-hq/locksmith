---
description: Plant decoy secrets, get told when someone guesses 2FA codes, and answer to agents that probe for secrets.
nav: Security monitoring
plans: [team, business, enterprise]
---

# Security monitoring

| | Plan |
|---|---|
| A decoy is refused to every agent and user, and each use is recorded | Every plan |
| Plant decoys, the 2FA guessing alert, the **Security overview** page | Team, Business, Enterprise |
| Probing alerts, tuning, webhooks, automatic quarantine | Enterprise |

The pages are under **Security** in the console, for owners and admins.

## Decoy secrets

A decoy looks like any other secret, but nothing real uses it. Whoever reaches for it has no good reason to, so the
first use is an alert.

### Plant a decoy

1. Open **Security > Decoys** and choose **Plant a decoy**.
2. Pick a **Project** and an **Environment**.
3. Under **Looks like**, choose an AWS access key, a GitHub token, a Slack bot token or an API key, and give it a name
   like your real secrets have.
4. Choose **Plant decoy**.

Locksmith makes the value in the right format and seals it. Nobody sees it, and only owners and admins can tell that the
secret is a decoy. **Decoys** lists how often each one was used, and when last.

### When a decoy is used

The use is refused, whatever access the agent or user has, and it is written to the audit log. Owners are told in the
inbox and by email, by the [notification rules](notifications.md#choose-what-owners-are-told). Every try counts, but
repeats by the same agent or user within two minutes send one alert.

A decoy keeps working after the plan ends: it is still refused and reported. You can delete it like any secret.

## Alert for guessed 2FA codes

When someone uses up a user's [2FA codes](../sign-in/two-factor-authentication.md) with wrong guesses, Locksmith emails
that user and records it in their sign-in activity. A code is used up after five wrong tries, and the alert comes at two
used-up codes within an hour. Nobody else is told, the workspace's owners included.

## Security overview

**Security > Overview** shows the decoys and how often they were used, the alerts of the last 14 days, which agents and
users set off the most, and whether the audit log was verified.

## Detections

**Security > Detections** lists what Locksmith watches for. Two detections need Enterprise:

| Detection | Default | What happens |
|---|---|---|
| **An agent probing for secrets** | 10 refused requests within 10 minutes | Owners are told, and the agent is quarantined |
| **A user trying what their role does not allow** (from 0.2.0) | 20 refused changes within 10 minutes | Owners are told. Nothing is blocked |

With Enterprise you can switch a detection off, or change **Alert at** and **Within (minutes)**. **Back to the default**
undoes it. The 2FA guessing alert always uses its defaults, because it watches the user's account and not one workspace.

## Automatic quarantine

With Enterprise, an agent that uses a decoy, or that sets off the probing detection, is blocked with no end and its
sessions are revoked. Owners are told. An owner or admin lifts the block on the agent's page. A user is never blocked
automatically.

## Webhooks

With Enterprise, **Security > Webhooks** sends each decoy use, alert and quarantine to an https address as signed JSON.

1. Choose **Add webhook**.
2. Enter a **Name** and the **Address**, then choose **Add webhook**.

A workspace can have 10. A delivery that fails is sent again, in order, for 24 hours, so an event can arrive twice: tell
them apart by `seq`. The switch beside a webhook pauses it.

Each delivery carries `Locksmith-Signature`, `Locksmith-Signature-Algorithm`, `Locksmith-Key-Id` and
`Locksmith-Timestamp`. The public key is on the same page. [Audit
streaming](../self-hosting/audit-streaming.md#what-a-batch-looks-like) explains how to check the signature.

> [!SELF-HOSTED]
> Nothing is sent until the server has a [signing
> key](../self-hosting/audit-streaming.md#1-give-the-install-a-signing-key). To send to a host on your own network, add
> it to `LOCKSMITH_INTERNAL_HOSTS`.
