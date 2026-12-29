---
description: Let agents push to private Git hosts, query databases and call AWS and Google Cloud without holding a token, password or key.
nav: Git, databases and clouds
---

# Git, databases and clouds

## Git

`smith git setup` routes Git for your private hosts through Locksmith, so the agent pushes and pulls without a Git
token. It adds one `include.path` line to your Git config (the repository's, or your global one outside a
repository).

```sh
smith git setup
smith git status     # the forwarder's port, its include file and where it is installed
smith git teardown   # remove what setup added
```

`smith gh -- <args>` runs the GitHub CLI with a token that only `gh` sees, and redacts its output.

## Databases

`smith db connect <name>` opens a password-less local endpoint for a database named in `.locksmith.toml`
(`[db.<name>]`), inside a session, and prints its address, or runs a command with `DATABASE_URL` and the client's
usual variables pointing at it.

```sh
smith db connect app -- psql
```

With `--gateway <host>`, `<name>` is a [dynamic secret](../secrets/dynamic-secrets.md) on a self-hosted gateway, or one
of its Postgres bindings. The command gets the agent's own short-lived token as its password; the database password
never leaves the gateway.

> [!WARNING]
> The agent can run anything the database role allows. Bind a least-privilege role.

### Queries over MCP

An agent signed in to the gateway over MCP needs no database client. It calls `query_database` with the name of a
saved database or a [dynamic secret](../secrets/dynamic-secrets.md), and one SQL statement. The gateway signs in, runs
it, and answers with the rows. The agent needs access to the secret, and its database limits and approvals apply.

To save a PostgreSQL database:

1. In the database, create a user for agents with only the rights they need.
2. In the project's **Secrets**, open the environment and choose **Add database**. A project admin who may manage bindings
   can do this. Enter the address, the database, the user and the password, or paste a `postgresql://` URL.
3. Open the new secret and choose **Test user**. Locksmith signs in once and says how many tables the user can read and
   change, and which rights it has that agents seldom need.
4. Give agents access to the secret, as to any other.

The password is encrypted in your browser. If it is saved already, alone or inside a `postgresql://` URL such as
`DATABASE_URL`, add a **PostgreSQL** binding with that secret under **Agent Gateway**, **Bindings** instead. Only the
password is taken from the URL: the binding says which server, database and user it is for.

- The gateway must reach the database. Locksmith Cloud connects to public addresses only. A self-hosted gateway also
  reaches the private hosts named in `LOCKSMITH_INTERNAL_HOSTS` ([settings](../self-hosting/settings.md)).
- The connection is always encrypted, and the server's certificate is checked. If a public authority did not issue it,
  choose **Not checked**.
- A database saved as **Read only** refuses writes through Locksmith. The user's own rights are the real limit.
- **Access Broker**, **Sessions** lists every database session with its agent, length and result, never the query text.
  **End session** stops one that is still open within 10 seconds, with everything else the agent does in that session. The
  agent can connect again until you remove its access.
- A query only reads, unless the agent asks to write. The change is then saved when the statement ends well, or not at
  all.
- What an agent may read and change is what the database user may. Save one user that only reads, and another for the
  agents that also write.
- `query_database` refuses a superuser, which could reach the server's own files and programs. It doesn't refuse a user
  who may switch to a superuser role, so don't save one: **Test user** warns about it.
- A query may run for 30 seconds and answers with at most 1,000 rows or 1 MB. `COPY` to or from the client is refused.
- The audit log shows each query as a database session: who, which database, when and how long. It does not hold the SQL
  text.

## AWS

| Command | What it does |
|---|---|
| `smith aws creds --contained -- <cmd>` | Runs a command with 15-minute STS credentials that only that process sees. |
| `smith run --aws <profile> -- <cmd>` | Gives the command dummy credentials; Locksmith signs its AWS calls with the real ones. |
| `smith aws setup` | Adds a keyless AWS CLI profile whose credentials come from the gateway (`credential_process`). Writes no key. |
| `smith aws teardown` | Removes that profile. |

### Calls the gateway signs

An agent signed in to a gateway needs no AWS credential to call AWS. It sends the call to the relay unsigned, and the
gateway signs it:

```sh
smith relay --secret-id AWS_DEPLOY https://my-bucket.s3.eu-west-1.amazonaws.com/report.csv
```

- The secret needs an AWS binding, and the agent needs access to the secret.
- The gateway takes the service and region from the address, which must be an AWS service in the role's partition. API
  Gateway, load balancer and EC2 addresses are refused.
- CloudTrail shows each agent as its own session, `locksmith-` and the agent's ID.
- The agent can do what the role allows. Calls known to answer AWS credentials are denied, but AWS adds new ones, so use
  the role's own policies to narrow it.
- Limits go by method, host and path. Many AWS services take every call as a `POST`, so **Read only** asks before those
  reads too. An agent with limits can't name an AWS action in a `GET` call.
- A call can send 1 MiB and get back 10 MiB. For more, or for the AWS CLI and Terraform, hand out credentials instead.

### Credentials that are handed out

Credentials from the gateway need a grant that allows delegation and a binding that allows issuing them. The
credentials are visible to the process that receives them for their lifetime, so keep it short. They never last longer
than the agent's access: near its end they are shorter than asked, and in its last 15 minutes AWS credentials are refused,
because AWS makes none that short.

### AWS with no stored access key

The gateway can assume a role in your AWS account with its own AWS identity, so no access key exists to store or rotate.
On Locksmith Cloud it has one. A self-hosted gateway needs an AWS identity, named in `LOCKSMITH_AWS_TRUST_PRINCIPAL`
([settings](../self-hosting/settings.md)).

1. In the project's **Secrets**, open the environment and choose **Add cloud role**. A project admin can do this.
2. Create the role in AWS. It must trust the principal shown and require the external ID shown, which belongs to this one
   role. The CloudFormation template makes it: its managed policies are the most any agent can do with the role.
3. In **Agent Gateway**, **Bindings**, add a binding with that secret and paste the role's ARN. **Test role** signs in to
   it once, before you save, and shows the AWS account it reached. The test cannot do anything in the account.
4. Give agents access to it, as to any secret. Limits and approvals apply to it too.

## Google Cloud

An agent calls Google APIs through the gateway with no Google credential, and no service account key exists. The gateway
signs a short-lived identity token for the workspace, Google trades it for an access token, and the gateway adds that to
the call:

```sh
smith relay --secret-id GCP_REPORTS https://storage.googleapis.com/storage/v1/b/my-bucket/o
```

Google reads the gateway's public key from its address, so the gateway needs an https address that Google can reach. A
self-hosted gateway also needs `LOCKSMITH_GATEWAY_ISSUER_KEY`, and the server needs `LOCKSMITH_GATEWAY_URL`
([settings](../self-hosting/settings.md)). For a gateway that only your network reaches, give Google the key yourself:
save `jwks.json` from under the issuer's address and pass the file as `--jwk-json-path` when you create the
provider. Do it again when you change the key.

1. In the project's **Secrets**, open the environment and choose **Add cloud role**. A project admin can do this.
2. Open its row and choose **Google Cloud**. Run the commands shown: they make a workload identity provider that trusts
   the issuer, and let this one role act as a service account. What that account may do is the most an agent can do.
3. In **Agent Gateway**, **Bindings**, add a binding with that secret, choose **Google Cloud**, and paste the provider's
   name and the service account. Leave the account empty if you gave the role access itself. **Test access** signs in
   once, before you save, and shows the project it reached.
4. Give agents access to it, as to any secret. Limits and approvals apply to it too.

- Only `https://` addresses under `googleapis.com` are reached.
- Calls that make credentials are refused: Google's token and API key services, service account keys and signatures, and
  storage HMAC keys. So are batch calls, calls by RPC method name and headers that change a call's method, because
  limits could not read them.
- A call can send 1 MiB and get back 10 MiB.
- A token is used for up to an hour. After you remove trust in Google Cloud, it can work until then; removing the binding
  or the agent's access in Locksmith stops calls sooner.

### Tools that need the credentials themselves

Terraform, `gcloud` and Google's client libraries sign in on their own, so their calls cannot go through the gateway.
Run them with a short-lived access token instead:

```sh
smith gcp run -- terraform plan
```

The tool finds the token by itself: the command answers it as Google's metadata server does, on an address that only
this command and what it starts can use. `gcloud` gets a private file, which is removed when the command ends. No key
exists.

1. In the binding, enter a service account and turn on **Hand credentials to the agent**.
2. Give the agent a grant that allows delegation. The console gives access through the gateway only, so do this with the
   [HTTP API](../reference/http-api.md): `POST /v1/agents/{agent_id}/grants` with

   ```json
   { "secret_id": "...", "mode": "delegate", "scope": { "actions": ["*"], "resources": ["*"] } }
   ```

   Google cannot narrow a token, so a grant that names less than everything is refused. `max_duration_secs` in the
   scope sets the longest a token can last.

- The token can do everything the service account can. Give the account only the roles the agent needs.
- The command and the agent that runs it can read the token. It ends after 15 minutes, or up to an hour with
  `--duration-secs`, never past the end of the agent's access, and is renewed while the command runs. It works until it
  ends, even if you remove the access sooner.
- With more than one cloud role, name one: `--secret-id GCP_REPORTS`.
- `smith gcp run` works on macOS and Linux.

## Limit what an agent can do

Open the agent in the console, choose **Limit what this agent can do**, and pick what it can do without asking:

| Choice | What goes through | What waits for approval |
|---|---|---|
| Everything | Everything its access reaches | Nothing |
| Read only, ask before changes | `GET`, `HEAD` and `OPTIONS` calls, `git clone` and `git fetch` | Other calls, every push, databases and cloud credentials |
| Ask before deletes | Other calls and pushes | `DELETE` calls, pushes that delete or force, databases and cloud credentials |
| Ask every time | `git clone` and `git fetch` | Every call, every push, databases and cloud credentials |
| Custom rules | What your rules allow | What your rules ask for |

The choices go by HTTP method. Some services change things on `GET`, and many read with `POST`, so use custom rules for
those.

None of these choices holds a call to an MCP server's tool: each server's own access rules decide that. To keep an agent
off MCP servers, use custom rules and refuse them.

Custom rules match [HTTP calls](./http-relay.md#ask-before-a-call) by method, host and path. Access that is not an HTTP
call has a choice for each kind:

| Access | Choices |
|---|---|
| Git | Allow, ask before deletes and force pushes, ask before every push, or deny (cloning included) |
| Databases and [SSH servers](./ssh.md) | Allow, ask before it connects, or deny |
| Cloud credentials | Allow, ask before they are issued, or deny |
| MCP servers | Follow each server's access rules, or deny |

Limits apply to what goes through the gateway. Limits saved with rules before these choices existed refuse all four
until you save them again.

### Limit every agent in an environment

In the project's settings, open an environment's menu and choose **Limit agents**. The same choices then apply to every
agent that uses that environment's secrets, now and later, beside the agent's own limits. The strictest wins.

- The production environments a new project starts with are set to **Read only, ask before changes** for users' agents.
  Projects you already have keep what they had.
- **Apply to agent identities** makes agent identities, such as CI jobs and servers, wait too. It is off for a new
  project's production, because nobody may be there to approve.
- A project admin sets it. In production that takes the right to manage production access.
- Users can't approve past it for their own agents: a workspace owner or admin does.

What the agent asks for waits in the console under **Approvals**, and the agent's command fails with a line that says
so. Once someone approves it, run the same command again.

| Held | What the approver sees | How long an approval lasts |
|---|---|---|
| A push | Each branch and tag it creates, updates or deletes, and whether it may drop commits | Once, within an hour, for exactly those commits |
| An SSH login | The server and the user the agent logs in as | From 15 minutes to 24 hours. Open sessions stay open |
| A database connection | The database, its host and the user the agent connects as | From 15 minutes to 24 hours. Open connections end with it |
| Cloud credentials | The role, what the credentials allow and how long they last | Once, or from 15 minutes to 24 hours. In production, once only |

The gateway reads a push to see whether it only adds commits. When the push doesn't prove that, for example because the
commits are already on the server, it counts as a force push. A push the gateway can't read is refused, and so is a
signed push (`git push --signed`).

Approving a delete, a force push or cloud credentials in a production environment asks you for a fresh two-factor
authentication (2FA) code if you have 2FA turned on.
