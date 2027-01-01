---
description: Hand a secret to someone with a link that expires, without the server ever reading it.
nav: Share links
---

# Share links

A share link hands a value to someone who does not use Locksmith, or to a teammate. The value stays encrypted until the
link is opened in a browser. Anyone who has the link can open it until it expires, reaches its view limit or is revoked.

## Share a saved secret

From a secret's menu, choose **Share by link**. Workspace owners and admins and the project's admins can. The link holds
the secret's current version, and a production secret asks you to type its name first. Copy the link and send it the way
you would send any sensitive message: it is shown once.

## Share a value you paste

Each project has a **Secret sharing** page. Choose **Share a secret** there, then **New value**, and paste the value to
make a link for something that is not saved as a secret. Any member can.

## Set the limits

- **Expiration date**: from one minute to five years ahead, or **No expiration**. It starts at one day.
- **Maximum views**: from 1 to 999, or **No view limit**. It starts at one.

A link stops at whichever limit it reaches first. In Locksmith Cloud a plan may allow less, and the form then offers only
what it allows. Release 0.1.1 offers a few fixed choices instead; these limits need 0.2.0.

## Open a link

The page asks before it shows anything: **Reveal secret** counts as a view and decrypts the value in that browser. A
link that no longer works says so at once, and that counts no view.

## How it stays private

Your browser makes a one-time key for the link. For a saved secret, the gateway re-wraps the value's key to that link
key; the stored ciphertext does not change. The private half of the link key lives only in the link itself, after the
`#`, which browsers never send to a server. The API stores the ciphertext, the wrapped key and a hash for looking the
link up.

## Revoke a link

The **Secret sharing** page lists the links with their views and whether they are active, expired, used or revoked.
Owners and admins see every link, a project's admins see the project's, and other members see their own. **Revoke**
deletes a link's wrapped key, so it can no longer be opened. Someone who has already seen the value may have kept it.
Making, opening and revoking a link are recorded in the audit log.

> [!SELF-HOSTED]
> Sharing a saved secret needs the API to reach the gateway. The compose bundle and the Helm chart set this up; see
> `LOCKSMITH_GATEWAY_INTERNAL_URL` in the [Settings](../self-hosting/settings.md).
