---
description: The ways to sign in to Locksmith (email and password, Google, GitHub, single sign-on) and how an install turns each on.
nav: Ways to sign in
---

# Ways to sign in

Locksmith never keeps your password itself. A sign-in service signs you in and gives the console a token that says who
you are: the bundled one on a self-hosted install, the hosted one on Locksmith Cloud.

| Way to sign in | What you need |
|---|---|
| Email and password | Nothing: every install offers it. |
| Google | The sign-in service set up with a Google OAuth client. |
| GitHub | The sign-in service set up with a GitHub OAuth app. |
| [Single sign-on (SSO)](single-sign-on.md) | Your company's identity provider. Enterprise only. |

Whichever you use, the email the provider gives must be verified: a sign-in with an address the provider has not
verified is refused, so nobody can sign in as someone else's address.

All the ways you use with the same verified email open the same account. See [Account linking](account-linking.md).

## Turn on Google or GitHub on a self-hosted install

1. In the sign-in service, add Google or GitHub as an identity provider with your OAuth client's ID and secret. The
   provider's callback address is the sign-in service's broker endpoint for it, for example
   `https://auth.example.com/realms/locksmith/broker/github/endpoint`.
2. Add it to [`LOCKSMITH_CONSOLE_OIDC_PROVIDERS`](../self-hosting/settings.md), for example `email,google,github`, and
   restart. The sign-in page shows a button for each.

For GitHub, ask for the `user:email` scope: Locksmith needs your verified primary address.

## Choose which ways a workspace accepts

Owners and admins choose which ways to sign in their workspace accepts, under **Administration > Settings >
Authentication**. A workspace looks at how you signed in this time, not at the other ways your account has: if Acme
accepts only GitHub, you open Acme after a GitHub sign-in, and a Google sign-in is refused there even though it is the
same account. A new workspace accepts every way until its owners change that.

A workspace can also require [two-factor authentication (2FA)](two-factor-authentication.md), and on Enterprise,
[single sign-on](single-sign-on.md#5-try-it-then-require-it).
