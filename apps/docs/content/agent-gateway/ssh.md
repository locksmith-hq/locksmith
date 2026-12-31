---
description: Let agents log in to your servers over SSH without holding a private key.
nav: SSH servers
since: 0.2.0
---

# SSH servers

An agent can log in to a server without having the key. OpenSSH on the agent's machine connects to the server as usual,
and the gateway signs the login with the key it holds.

Before it signs, the gateway checks that:

- the agent has access to the key, and its limits allow the login;
- the server OpenSSH reached proved that it has the key you saved for it;
- the login is for the user you saved.

It signs nothing else. Every login and every refusal is in the [audit log](./audit-log.md).

## Add a server

A workspace owner or admin does this once for each server.

1. On the server, make a user for agents, with only the rights they need. An agent can do whatever that user can.
2. In the project's **Secrets**, open the environment and choose **Add SSH server**. Enter the host, the port and the user.
3. Enter the server's public key. To get it, run this on the server:

   ```sh
   cat /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Choose **New key**, and add the line shown to `~/.ssh/authorized_keys` of that user. The browser makes the key and
   encrypts its private half before it is sent. You can use an existing key instead if it is an Ed25519 key without a
   passphrase.
5. Give agents access to it, as to any secret.

Each server needs a key of its own.

## Log in

The agent signs in with `smith login --agent` first, then:

```sh
smith ssh list                                   # the servers it may log in to
smith ssh connect WEB_1                          # a shell
smith ssh connect WEB_1 -- systemctl status app  # one command
```

Scripts, Git and tools that start `ssh` themselves work inside `smith ssh run`:

```sh
smith ssh run -- ./deploy.sh
smith ssh run -- scp build.tar.gz WEB_1:/srv/app/
smith ssh run -- git clone ssh://git.example.com/srv/app.git
```

In that command, `ssh`, `scp`, `sftp` and Git reach a saved server by its name or its host. Other hosts
work as before, with your own `~/.ssh/config`. For a saved server only the settings on how to reach it are used, so a
`ProxyJump` for a server behind a bastion works. Your own keys are never tried on a saved server, so a login that
Locksmith refuses does not go through with one of them.

## Approvals

The **Databases and servers** choice in an agent's [limits](./git-databases-and-aws.md#limit-what-an-agent-can-do) covers
SSH logins: allow, ask before it connects, or deny. The approver sees the server and the user. An approval lasts from 15
minutes to 24 hours, and the agent can log in to that server again until it ends. **Read only** holds logins for approval
too, because Locksmith can't tell which commands only read.

## What to know

- The agent's machine must reach the server. The connection does not go through the gateway, so the gateway needs no
  way into your network.
- Locksmith records the login, not the commands. Use the server's own logs for those.
- Removing the server or the agent's access stops the next login. A session that is already open stays open until you
  end it on the server.
- The agent's machine needs OpenSSH 8.9 or newer, on macOS or Linux. Older versions don't say which server they reached,
  so the gateway signs nothing for them.
- Agent forwarding is refused: another server can't use the agent's logins.
- When you replace a server's own key, update it in **Agent Gateway**, **Bindings**. Until then logins are refused.
