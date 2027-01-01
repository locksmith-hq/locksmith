---
description: Replace AWS access keys and PostgreSQL passwords on a schedule, and get reminders for every other secret.
nav: Secret rotation
plans: [team, business, enterprise]
since: 0.2.0
---

# Secret rotation

Rotation replaces a secret on a schedule. Locksmith makes the new value, tests it and saves it as the next version, so
agents and [syncs](sync-to-other-systems.md) get it without anyone handling it. The old value keeps working for a while,
then ends.

| Type | What happens |
|---|---|
| **AWS access key** | Locksmith makes a new key for an IAM user and deletes the old one |
| **PostgreSQL password** | Two logins take turns, and the waiting one gets a new password |
| **Reminder** | Nothing is replaced. Locksmith says when to replace the secret by hand. For any secret |

> [!SELF-HOSTED]
> Rotation is part of the [Enterprise image](../self-hosting/enterprise.md). AWS access keys need
> `LOCKSMITH_AWS_TRUST_PRINCIPAL`, and a database on a private address has to be listed as an
> [internal service](../self-hosting/internal-services.md).

## Add a rotation

Workspace owners and admins and the project's admins can. Open the project's **Lifecycle > Rotation** tab, choose **Add
rotation**, then the type and the environment.

### AWS access key

1. Pick the secrets that hold the **Access key ID** and the **Secret access key**, and enter the **IAM user**. If both
   secrets are empty, Locksmith makes the first key.
2. Choose **Download CloudFormation template** and create a stack from it in your AWS account. It makes a role that can
   manage this user's access keys and nothing else. Paste the role's ARN. Locksmith stores no AWS admin key.
3. Set the schedule and choose **Add and test**.

### PostgreSQL password

1. Say what your apps read: a user name and a password, or a database URL. Pick those secrets.
2. Pick a secret of its own for the **Password of the waiting login**, with that login's password already saved in it.
3. Enter the server and the database, then the two logins. The form shows the commands to run once in `psql`: they make
   two logins that act as one role, so they share its tables.
4. Set the schedule and choose **Add and test**.

Each login changes only its own password, so Locksmith needs no database admin. Your apps have to read the user name
from Locksmith too, because it changes with every rotation.

A rotation stays off until its test passes. The test changes nothing.

### Reminder

Pick the secret and choose **Add reminder**. When it is due, workspace owners and admins and the project's admins hear
of it. The next reminder counts from the day you save a new value.

## Schedule

- **Rotate every** 7, 14, 30, 60, 90, 180 or 365 days. It starts at 30.
- **Keep the old key for** or **Keep the old password for** 1 hour, 1 day, 3 days or 7 days. It starts at one day, and
  has to be shorter than the time between two rotations.

## Apps and agents that use the secret

1. Agents get the new value from their next call, and syncs copy it.
2. The time the old value keeps working starts once every sync of the environment has delivered the new one.
3. If something still uses the old value when it is due to end, Locksmith leaves it working for up to 7 more days and
   tells you. Then it ends.

An app that read the secret when it started needs a restart before the old value ends.

**Rotate now** in the menu does not wait for the schedule. If the secret leaked, choose **It leaked: end it once the new
one is delivered**. **End the old key now** or **End the old password now** ends an old value early.

Secret scanning can start a rotation by itself: see
[Rotate a leaked secret](secret-scanning.md#rotate-a-leaked-secret).

## When a rotation fails

Locksmith keeps the value in use and tells workspace owners and admins and the project's admins, in the inbox and by
email. The rotation's row says why, and **History** lists the last runs. It tries again the next day.

## Limits

- It replaces AWS access keys and PostgreSQL passwords only. Use a reminder for the rest.
- A secret that a connection or a dynamic secret signs in with cannot be rotated. Use a reminder.
- A secret has one rotation or reminder.
- A rotation does not wait for [change approval](../users-and-access/change-approvals.md).
- When the plan ends, no new rotation starts. One that is under way is finished.

For a login that exists only while an agent uses it, see [Dynamic secrets](dynamic-secrets.md).
