---
description: Two-factor authentication (2FA) with an authenticator app or a code sent by email, recovery codes, and the authentication rules a workspace can require.
nav: Two-factor authentication (2FA)
---

# Two-factor authentication (2FA)

Two-factor authentication adds a second step at sign-in: after the password (or Google or GitHub), Locksmith asks for a
six-digit code, and the console opens only once it is entered. The code comes from an authenticator app or by email.
It is on every plan.

## Use an authenticator app

Authenticator apps work from 0.2.0. An app is the stronger choice: someone who gets into your mailbox still cannot sign
in. Any app that supports time-based one-time passwords (TOTP) works, a password manager included.

1. In **User settings > Authentication**, choose **Set up** next to **Authenticator app**. Locksmith first asks for a
   code by email, unless you entered one in the last 10 minutes.
2. Scan the QR code with the app, or type the setup key into it.
3. Enter the code the app shows. From then on every new sign-in asks for one, and no code is sent by email.
4. Save the 10 **recovery codes** somewhere safe. They are shown once.

A recovery code signs you in when the app is not at hand. Enter it in place of the app's code; each works once, and
Locksmith emails you when one is used. After 5 wrong codes none is accepted for 15 minutes.

To change phones, choose **Remove** next to **Authenticator app** and set it up again. Removing it brings back codes by
email. On a server that cannot send email, it turns your 2FA off.

## Use a code by email

In **User settings > Authentication**, turn on **Two-factor authentication (2FA)**. From then on every new sign-in asks
for a code sent to your email. A code lasts 10 minutes and allows 5 tries.

- A new code can be sent after 30 seconds, and at most 5 codes an hour. A new code replaces the one before it.
- Codes are kept only as a hash and are never logged.

Once a code is entered, from the app or by email, that sign-in counts as proven until you sign out, for at most 30 days
(12 hours with a sign-in provider that gives no session id). A new sign-in asks again. A sensitive change, such as
making someone an owner, asks for a code entered in the last 10 minutes.

## Require it for a workspace

Owners and admins set the workspace's rules in **Administration > Settings > Authentication**: which ways of signing in
are allowed, and, with **Require two-factor authentication (2FA)**, whether every member must enter a code. A member
with an authenticator app uses it; the others get the code by email. A sign-in through the workspace's [single
sign-on](single-sign-on.md#5-try-it-then-require-it) needs no code unless the workspace asks for one there too. Admins
can only tighten the rules: turning the code off, or letting a way of signing in back in, is for owners. A member who
signs in a way the workspace does not allow, or without a code it requires, cannot open that workspace.

## Lost access

- **You lost your phone:** sign in with a recovery code, then remove the authenticator app and set it up again.
- **You lost your phone and your recovery codes, or your email:** when it is the workspace that requires the code, an
  owner or admin can open your page under **Administration > User Management** and choose **Give a sign-in pass**. It
  lets you in without a code for 24 hours, and the workspace's owners are told. Only an owner gives one to another
  owner. A pass does not skip a code you turned on yourself.

> [!SELF-HOSTED]
> Codes by email need SMTP settings (see the [Settings](../self-hosting/settings.md)); an authenticator app works
> without them. Authenticator secrets are encrypted under a key made from the server's agent signing key, so replacing
> that key turns every authenticator app off and codes come by email again. On a server without email, users sign in with
> a recovery code, then remove the app and add it again.
> If someone is locked out, `locksmith sign-in-rules reset` on the server resets every workspace's rules, turns 2FA off
> for every user and removes their authenticator apps.
