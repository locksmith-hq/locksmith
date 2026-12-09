---
description: Hand a secret to someone once with a link that only they can open, without the server ever reading it.
nav: Share links
---

# Share links

A share link hands a value to someone who does not use Locksmith, or to a teammate, once. The value stays encrypted
until the link is opened in a browser.

## Share a saved secret

From a secret's menu, choose **Share by link**. A production secret asks you to type a confirmation first. Copy the
link and send it the way you would send any sensitive message.

## Share a value you paste

Each project has a **Sharing** page. Paste a value there to make a link for something that is not saved as a secret.

## How it stays private

Your browser makes a one-time key for the link. For a saved secret, the gateway re-wraps the value's key to that link
key; the stored ciphertext does not change. The private half of the link key lives only in the link itself, after the
`#`, which browsers never send to a server. The API stores the ciphertext, the wrapped key and a hash for looking the
link up.

## Revoke a link

Each project's Sharing page lists its links. Revoking one deletes its wrapped key, so the link can no longer be
opened. Making, opening and revoking a link are recorded in the audit log.

> [!SELF-HOSTED]
> Sharing a saved secret needs the API to reach the gateway. The compose bundle and the Helm chart set this up; see
> `LOCKSMITH_GATEWAY_INTERNAL_URL` in the [Settings](../self-hosting/settings.md).
