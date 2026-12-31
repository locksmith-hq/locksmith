---
description: Add, change and roll back secrets. Values are sealed in your browser, so the server stores only ciphertext.
nav: Add and edit secrets
---

# Add and edit secrets

## Add a secret

Open a project, pick the environment and choose **Add secret**. Give it a name, such as `STRIPE_KEY`, and paste the
value. Names have capital letters, numbers and underscores. Agents cannot use a value shorter than 8 characters through
Locksmith.

For the password of a PostgreSQL database that agents query, an SSH server or an AWS or Google Cloud role, choose
**Add database**, **Add SSH server** or **Add cloud role** instead. See
[Git, databases and clouds](../agent-gateway/git-databases-and-aws.md) and [SSH servers](../agent-gateway/ssh.md). These
need 0.2.0.

## Import many secrets

In an environment, choose **Import**, then paste `.env` lines, a JSON object or YAML, or choose a file of up to 1 MB.
**Review** lists each name and what will happen to it. A secret that already exists is skipped, unless you turn on
**Replace secrets that already exist**, which adds a new version. The values are read and encrypted in your browser.

From 0.2.0 you can import a `.env` file from the command line, where each value is encrypted on your computer:

```sh
smith login --user
smith import dotenv .env --project shop --env development
```

`--dry-run` shows what would be imported, and `--new-version` replaces the values of secrets the environment already
has. Once the workspace has every value, `smith` asks whether to delete the file.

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

To change a value, choose **New version** in the secret's menu. Every change makes a new version, and agents use the
newest one within seconds. Open a secret to see its versions and when each was saved, never the values. The project's
**Activity** tab shows who changed what.

From 0.2.0, **Restore** beside an older version saves its value again as a new version. To put a whole project back, see
[Point-in-time recovery](point-in-time-recovery.md).

Where [changes to secrets need approval](../users-and-access/change-approvals.md), a new value waits until another user
approves it, and agents keep using the current one.

## Delete a secret

Choose **Delete** in the secret's menu. The window lists what uses the secret, such as MCP servers, bindings and share
links. Type the secret's name to confirm. Every version goes, and an agent that uses the secret is refused from its
next call.

## Values never render

The console shows names, versions and who changed what. It does not show a saved value back to you. To use a
secret, run a command with it ([Run with secrets](run-with-secrets.md)) or let an agent use it through the gateway.
To hand a value to someone once, make a [share link](share-links.md).
