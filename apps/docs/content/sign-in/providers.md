---
description: The ways to sign in to Locksmith (email and password, Google, GitHub, single sign-on) and how an install turns each on.
nav: Ways to sign in
---

# Ways to sign in

Locksmith never keeps your password itself. A sign-in service signs you in and gives the console a token that says who
you are: the bundled one on a self-hosted install, the hosted one on Locksmith Cloud.

| Way to sign in | What you need |
|---|---|
| Email and password | Nothing: it is on from the start. |
| Google | The sign-in service set up with a Google OAuth client. |
| GitHub | The sign-in service set up with a GitHub OAuth app. |
| [Single sign-on (SSO)](single-sign-on.md) | Your company's identity provider, with the Team, Business or Enterprise plan. Self-hosted, an Enterprise licence. |

Whichever you use, the email the provider gives must be verified: a sign-in with an address the provider has not
verified is refused, so nobody can sign in as someone else's address. On a self-hosted install, the setup link or an
invite link proves the address too.

A password, Google and GitHub with the same verified email open the same account. See
[Account linking](account-linking.md).

## Turn on Google or GitHub on a self-hosted install

1. In the sign-in service, add Google or GitHub as an identity provider with your OAuth client's ID and secret. The
   provider's callback address is the sign-in service's broker endpoint for it, for example
   `https://auth.example.com/realms/locksmith/broker/github/endpoint`.
2. Add it to [`LOCKSMITH_CONSOLE_OIDC_PROVIDERS`](../self-hosting/settings.md), for example `email,google,github`, and
   restart. The sign-in page shows a button for each.

For GitHub, ask for the `user:email` scope: Locksmith needs your verified primary address.

## Choose which ways a workspace accepts

Owners and admins choose which ways to sign in their workspace accepts, under **Administration > Settings >
Authentication**, in **Sign-in methods**. A workspace looks at how you signed in this time, not at the other ways your
account has: if Acme accepts only GitHub, you open Acme after a GitHub sign-in, and a Google sign-in is refused there
even though it is the same account. A new workspace accepts every way until its owners change that. Only owners let a
way back in.

A workspace can also require [two-factor authentication (2FA)](two-factor-authentication.md), and with the Team,
Business or Enterprise plan, [single sign-on](single-sign-on.md#5-try-it-then-require-it).

## See your devices

From 0.2.0, **User settings > Devices** lists the browsers you opened the console from, where and when each was last
seen, and whether it is signed in. Only you see the list. **Sign out all other devices** ends every session but this
one, and Locksmith emails you when a new device signs in.

> [!SELF-HOSTED]
> The list needs sign-in with a session cookie, which is off until you set `LOCKSMITH_OIDC_CLIENT_ID` and the settings it
> names. See [Settings](../self-hosting/settings.md).
