---
description: Give an agent a bounded session with scopes and a lifetime, see what is running, and revoke it at once.
nav: Sessions
---

# Sessions

A session is a bounded period in which an agent may act. It has scopes, a lifetime and a project and environment, and
it ends when its lifetime runs out or when you revoke it.

## Start a session

`smith session start` asks for your passphrase once, then runs the agent and lets it and every process it starts act
for the session's lifetime.

```sh
smith session start --ttl 2h --scope run --scope http -- claude
```

| Option | Default | Meaning |
|---|---|---|
| `--ttl` | `8h` | How long the session lasts: `90s`, `30m`, `8h`, `2d`. |
| `--scope` | `run git http db aws` | What the session allows (repeat it for several): `run` (inject secrets into a command), `git` (the Git forwarder), `http` (the HTTP relay and `lsk_` tokens), `db` (database relays), `aws` (AWS signing and credentials). |
| `--project`, `--env` | from `.locksmith.toml` | Which project and environment the session uses. |

An agent can also start a session for itself without your passphrase, but only inside the limits of your
[agent policy](agent-policy.md).

## See and stop sessions

```sh
smith status        # the daemon's lock state and the active sessions
smith revoke <id>   # end one session now
smith revoke --all  # end every session now
smith lock          # lock the vault
```

In the console, **Agent Gateway > Sessions** lists the sessions, and each opens a page with what it did. There are four
ways to stop agents, each within 10 seconds:

| To stop | Do this |
|---|---|
| One session | Open it and choose **Revoke session** |
| One agent | Open it under **Agent Gateway > Agents** and block it, for a while or until you unblock it |
| Every agent of a user | Block the user's agents from their row in **Administration > User Management** |
| Every agent | Choose **Pause all agents** under **Agent Gateway > Policies**. Owners and admins can |

You stop your own agents; owners and admins stop anyone's. A block on a user also covers agents that they connect later:
connecting is refused while the block lasts. When the block ends, the sessions it held carry on without a new sign-in; a
revoked session does not come back.

## What the console counts as one session

From 0.2.0, one conversation of the agent, by the ID that the agent itself gives it. It stays the same when the agent
signs in again, or is closed and goes on with the conversation later. A session starts with its first call through the
gateway, is live while it was used in the last 15 minutes, and goes on with the next call after that.

| Agent | How Locksmith learns the conversation |
|---|---|
| Codex | It says so with each call |
| Claude Code | The Locksmith plugin says so before each call. An MCP server that you added by hand beside the plugin does not |
| `smith` and Git, run by Claude Code or Codex | From the agent's environment |

Where nobody says it (other agents over MCP, and plain PostgreSQL logins), each token the agent signs in with is a session
of its own.
