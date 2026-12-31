---
description: How Google, GitHub and a password with the same verified email open one Locksmith account, and why single sign-on does not join by email.
nav: Account linking
since: 0.2.0
---

# Account linking

Google, GitHub and a password open the same account when their email is the same. When you sign in a new way with an
email address that the provider has verified and that already belongs to an account, the new way is added to that
account. Your workspaces, roles, settings and two-factor authentication (2FA) stay as they are. A company's single
sign-on follows [rules of its own](#linking-and-single-sign-on).

For example, you sign up with Google as `dana@example.com`. Later you choose **Continue with GitHub**, and GitHub
reports `dana@example.com` as verified. You land in the same account, and Locksmith emails `dana@example.com` to say
GitHub was added.

## What links and what does not

| The new sign-in | Result |
|---|---|
| Same email, verified by the provider | Added to the existing account. You get an email, and the account's activity shows "Sign-in method added". |
| Same email, not verified by the provider | Refused. Verify the address with the provider, then sign in again. |
| Another email | A separate account. |
| A company's [single sign-on](single-sign-on.md) | Never added by email. See [Linking and single sign-on](#linking-and-single-sign-on). |

Matching ignores upper and lower case. Only the address decides: a different name or picture at the provider does not
matter.

## See your sign-in methods

**User settings > Authentication > Sign-in methods** lists every way into your account, and marks the one you used
this time.

If you get an email about a sign-in method you did not add, someone signed in to that provider with your address.
Change the password at that provider, turn on [2FA](two-factor-authentication.md), and tell your workspace admin.

## Linking and single sign-on

A sign-in through a workspace's identity provider never joins an existing account because the email is the same.
Otherwise whoever runs an identity provider could open the account of any address it names.

- The first single sign-on makes an account of its own, apart from one you may already have with the same address.
- On a self-hosted install, a user who already has a password is asked for it once instead, at their first single
  sign-on. After that both open the same account.

Each workspace decides by the way you signed in this time. One that **requires single sign-on** refuses your password,
Google or GitHub sign-in, even when it opens the same account.

## Email changes

Your account's email is the one from the first way you signed in. If another provider later reports a different
address for you, Locksmith keeps that address with that sign-in method only: it does not change your account's email
or link anything new.
