---
description: Decide what an agent may do without your passphrase, in a policy file that only you can change.
nav: Agent policy
---

# Agent policy

An agent can start a session for itself, without your passphrase, only inside the limits you write in
`agent-policy.toml`. The file lives in the Locksmith config folder, outside any Git work tree. It must be owned by you
and not writable by your group or others; Locksmith reads it when the vault unlocks and ignores it otherwise.

```toml title="agent-policy.toml"
max_ttl_secs = 3600
scopes = ["run", "http"]

[relay]
allow_private = ["10.0.0.12:443"]    # exact ip:port of an internal HTTPS upstream

[projects.default]
envs = ["development"]
inject = ["DATABASE_URL"]            # optional; by default nothing is injectable

[projects.default.http.LANGFUSE_SECRET_KEY]
hosts = ["us.cloud.langfuse.com"]
```

| Setting | Meaning |
|---|---|
| `max_ttl_secs` | The longest session an agent may start. |
| `scopes` | The scopes an agent-started session may have. |
| `relay.allow_private` | Private addresses the relay may reach, as exact `ip:port`. Every other private address is refused. |
| `projects.<name>.envs` | The environments an agent may use in that project. |
| `projects.<name>.inject` | The keys `smith run` may put into a command's environment. Every other key is relay-only. |
| `projects.<name>.http.<KEY>.hosts` | The hosts the relay may send that key to. Hosts in a repository's `.locksmith.toml` are not used for agent-started sessions. |

> [!WARNING]
> Keys in `inject` reach a process the agent controls, which can print them in another form. Inject only what a
> trusted command needs.
