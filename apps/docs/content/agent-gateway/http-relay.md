---
description: Let an agent call an HTTP API with a key it never sees, using an opaque token the relay swaps for the key.
nav: HTTP relay
---

# HTTP relay

The HTTP relay lets an agent call an API with a key it never holds. The agent holds an opaque `lsk_` token instead.
The relay accepts the token only from the session it was made for, only towards the hosts it was made for, swaps it
for the real key on the way out and redacts the key from the response.

## Make a token

```sh
smith token issue STRIPE_KEY --host api.stripe.com --placement bearer
```

| Option | Meaning |
|---|---|
| `--host` | A host the token may reach. Repeat it for several; `*.example.com` covers subdomains. |
| `--placement` | Where the key goes: `bearer`, `basic`, `header:<Name>` or `query:<param>`. Comma-separate for several. |
| `--provider` | Take the hosts and placement from the built-in catalog instead. `smith http providers` lists it. |

The token is a placeholder, not the key: printing it, logging it or pasting it elsewhere gives nothing away.

```sh
smith token ls             # live tokens: key names, hosts, placement, session (never values)
smith token revoke lsk_ab  # one token (the token or its first 12 characters)
smith token revoke --all
```

## Through a gateway

An agent that signed in to a gateway (`smith login --agent`, or through MCP) can call through it directly:

```sh
smith grants                                                            # the secrets this agent may use: names and hosts, never values
smith relay --secret-id GITHUB_TOKEN https://api.github.com/user/repos  # the gateway attaches the key
```

The binding of each secret says which host it belongs to and how it is attached. The console sets it up when you save
a secret for a known service, and you can add or edit it under **Bindings**.

A secret with no binding is handled by its environment:

- **Development and staging:** it is bound to the first `https` host an agent uses it with, and owners are told.
- **Production:** it is never bound on first use. The gateway answers `binding_required` until an owner or admin binds
  it on the **Bindings** page.
- An internal host (see [Internal services](../self-hosting/internal-services.md)) is never bound on first use, in any
  environment.

## Ask before a call

An agent's limits say which methods, hosts and paths it may call. A rule can allow a call, deny it, or ask for approval
first. A call that needs approval is refused with `approval_required` and waits in the console under **Approvals**. The
agent sends the same call again once someone approves it.

The same limits have a choice each for Git, databases, cloud credentials and MCP servers. See
[Git, databases and clouds](./git-databases-and-aws.md#limit-what-an-agent-can-do).

The refusal carries `approval_id` and, when the gateway knows the console's address, `approval_url`, a link that opens
the approval. The agent can ask how it stands with the `check_approval` tool, or with
`GET /v1/approvals/{approval_id}?wait=50`, which answers as soon as someone decides and after 50 seconds at most. The
state is `waiting`, `approved`, `denied` or `expired`. An approval that has been used also reads `expired`.

Whoever decides sees the method, host, path, query, headers and body. Anything named or shaped like a credential is cut
out and marked `[REDACTED]`, and a part that is too long to show in full says so. Locksmith deletes the query, headers
and body as soon as the call is decided.

An approval of one call is used once, within an hour, and covers the call exactly. If the agent changes the query, a
header or the body, it has to ask again. These headers only describe the client, so they may differ and are not listed:
`Accept`, `Accept-Language`, `Idempotency-Key`, `Traceparent`, `Tracestate`, `User-Agent` and `X-Request-Id`.

An approval can also last from 15 minutes to 24 hours. It then covers calls to the same method, host and path, whatever their
query, headers and body. A `DELETE` is always approved one call at a time. Approving one in a production environment
asks you for a fresh two-factor authentication (2FA) code if you have 2FA turned on.

By default the agent's own user approves its calls. If a workspace owner or admin set the limit, or the agent has no
user, an owner or admin approves. On the Team and Enterprise plans, an owner or admin can choose the approvers of an
environment instead: open the project's **Environments**, then **Agent approvers** in the environment's menu, and choose
users and groups. From then on:

- Every held call that uses the environment's secrets goes to them. They are notified, and see it under **Approvals**.
- The agent's own user can still refuse a call but not approve it, even if they are one of the approvers.
- Workspace owners and admins can always approve.
- A call that combines secrets of several environments needs an approver of all of them, or an owner or admin.
- What others had approved for a while with these secrets ends, and the agent asks again.

The audit log names the approval on every call it let through, with the user who approved it. **Activity** shows them
next to the call.

An agent with limits cannot send `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override`. Some services run the
method these headers name instead of the one the limits checked. The gateway answers `limit_denied`. Some services
also read the method from a `_method` field in the query or a form body. Limits don't check that field, so ask for
approval before `POST` calls to such a service.

## Explicit-proxy mode

Some tools cannot be pointed at a relay address. For them, `smith http ca install` makes a local certificate authority
that is limited to the hosts you enable, so the tool's own HTTPS calls can go through the relay. It is off unless you
turn it on; `smith http ca status` shows it and `smith http ca uninstall` removes it from the trust store, the vault
and disk.

> [!CAUTION]
> The relay redacts the key and its standard encodings from responses. A host that reflects the key back in some other
> form is out of scope, so bind keys only to the hosts that need them.
