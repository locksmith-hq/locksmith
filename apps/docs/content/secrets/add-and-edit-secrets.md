---
description: Add, change and roll back secrets. Values are sealed in your browser, so the server stores only ciphertext.
nav: Add and edit secrets
---

# Add and edit secrets

## Add a secret

Open a project, pick the environment and choose **Add secret**. Give it a name, such as `STRIPE_KEY`, and paste the
value. You can also import a `.env` file into a project from the command line with
`smith import dotenv .env` after `smith login --user`: each value is encrypted on your computer before it is sent.

## Sealed in your browser

The console encrypts the value in your browser before it is sent. It seals the value to the environment's key, and
only the Locksmith gateway can open it again. The API and the database never see the value.

A value may have several lines, such as a private key or a JSON file: paste it as it is and its line breaks are kept.

> [!IMPORTANT]
> The console checks that the environment's key was signed by your install's signing key, which is built into the
> console. A server that tried to hand out a key of its own would be refused, so the browser never seals a value to a
> key the gateway did not make.

Keys use a hybrid post-quantum scheme: see [Post-quantum cryptography](../security/post-quantum.md).

## Versions

Every change makes a new version, and agents use the newest one within seconds. A secret's history lists who changed it and when, never the values. **Restore this
version** brings an older value back as a new version; to put a whole project back, see
[Point-in-time recovery](point-in-time-recovery.md).

## Values never render

The console shows names, versions and who changed what. It does not show a saved value back to you. To use a
secret, run a command with it ([Run with secrets](run-with-secrets.md)) or let an agent use it through the gateway.
To hand a value to someone once, make a [share link](share-links.md).
