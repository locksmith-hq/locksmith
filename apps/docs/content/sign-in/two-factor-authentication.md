---
description: Two-factor authentication (2FA) with a code sent by email, and the authentication rules a workspace can require.
nav: Two-factor authentication (2FA)
---

# Two-factor authentication (2FA)

Two-factor authentication adds a second step at sign-in: after the password (or Google or GitHub), Locksmith emails a six-digit
code, and the console opens only once it is entered. It is on every plan.

## Turn it on for yourself

In **User settings > Two-factor authentication (2FA)**, turn on **Use 2FA with an email code**. From then on every new sign-in asks for a code. A code lasts 10 minutes and
allows 5 tries.

- A new code can be sent after 30 seconds, and at most 5 codes an hour. A new code replaces the one before it.
- Once the code is entered, that sign-in counts as proven until you sign out, for at most 30 days (12 hours with a
  sign-in provider that gives no session id). A new sign-in asks again.
- Codes are kept only as a hash and are never logged.

## Require it for a workspace

Owners and admins set the workspace's rules in **Administration > Settings > Authentication**: which ways of signing in are allowed, and
whether every member must enter an email code. Admins can only tighten them: turning the code off, or letting a way of
signing in back in, is for owners. A member who signs in a way the workspace does not allow, or without a
code it requires, cannot open that workspace.

## Lost access to your email

An owner or admin can give a member a **sign-in pass** from the member's page. It lets them sign in without a code
for 24 hours, and the workspace's owners are told.

> [!SELF-HOSTED]
> Codes are sent by email, so an install needs SMTP settings for them (see the [Settings](../self-hosting/settings.md)).
> If you are locked out, `locksmith sign-in-rules reset` on the server resets the workspace's rules.
