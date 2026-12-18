---
description: How Google, GitHub, a password and single sign-on with the same verified email open one Locksmith account, and when they do not.
nav: Account linking
---

# Account linking

You are one person to Locksmith however you sign in. When you sign in a new way with an email address that the
provider has verified and that already belongs to an account, the new way is added to that account. Your workspaces,
roles, settings and two-factor authentication (2FA) stay as they are.

For example, you sign up with Google as `dana@example.com`. Later you choose **Continue with GitHub**, and GitHub
reports `dana@example.com` as verified. You land in the same account, and Locksmith emails `dana@example.com` to say
GitHub was added.

## What links and what does not

| The new sign-in | Result |
|---|---|
| Same email, verified by the provider | Added to the existing account. You get an email, and the account's activity shows "Sign-in method added". |
| Same email, not verified by the provider | Refused. Verify the address with the provider, then sign in again. |
| Another email | A separate account. |
| Single sign-on, on a domain the workspace has verified | Added to the existing account with that address. |
| Single sign-on, on a domain no workspace has verified | A separate account: a company's identity provider can only speak for the domains it proved. |

Matching ignores upper and lower case. Only the address decides: a different name or picture at the provider does not
matter.

## See your sign-in methods

**User settings > Authentication > Sign-in methods** lists every way into your account, and marks the one you used
this time.

If you get an email about a sign-in method you did not add, someone signed in to that provider with your address.
Change the password at that provider, turn on [2FA](two-factor-authentication.md), and tell your workspace admin.

## Linking and single sign-on together

A linked account can hold single sign-on and, say, Google at the same time. Each workspace still decides by the way
you signed in this time:

- a workspace that **requires single sign-on** refuses your Google sign-in and asks for single sign-on, even though
  it is the same account;
- your personal workspace, and workspaces that accept Google, open with either.

So adding a personal way in never gets around a company's rules, and a company's identity provider never takes over
an account on an address it has not proved.

## Email changes

Your account's email is the one from the first way you signed in. If another provider later reports a different
address for you, Locksmith keeps that address with that sign-in method only: it does not change your account's email
or link anything new.
