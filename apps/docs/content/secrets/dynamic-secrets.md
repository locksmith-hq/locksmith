---
description: Give each agent session its own PostgreSQL login, made when it connects and removed when it is done.
nav: Dynamic secrets
plans: [enterprise]
runs: [self-hosted]
since: 0.2.0
---

# Dynamic secrets

A dynamic secret has no stored value. When an agent uses it, the gateway makes a PostgreSQL login for that agent's
session, connects with it, and removes it afterwards. A session is one conversation of the agent, and a client that
names no conversation, such as `psql`, gets a new login with each new token. No two sessions share a login, so the
database's own log says which one did what, and there is no long-lived password for anyone to leak. The agent never
sees the login's password.

## Prepare the database

Dynamic secrets need PostgreSQL 16 or later. Run these once in `psql`, as the database's owner:

```sql
CREATE ROLE app_readonly NOLOGIN;
GRANT pg_read_all_data TO app_readonly;
CREATE ROLE locksmith_admin LOGIN CREATEROLE;
GRANT app_readonly TO locksmith_admin WITH ADMIN OPTION, INHERIT FALSE, SET FALSE;
\password locksmith_admin
```

`app_readonly` decides what agents may do: every login acts as it. This one reads every table; grant it something else
to give agents more or less. `locksmith_admin` makes and removes the logins and cannot read your data itself.

## Add one

1. Open the project's **Lifecycle > Dynamic secrets** tab and choose **Add dynamic secret**. Fill in the server, the
   database, the two roles and `locksmith_admin`'s password. The password is encrypted in your browser and saved as a
   secret of its own in the same environment, such as `ORDERS_DB_ADMIN_PASSWORD`. Only the gateway opens it. If you
   already keep it in Locksmith, choose **Use a saved secret** instead.
2. **Add and test** makes a login, signs in with it and removes it. The dynamic secret is on once that works.
3. Choose **Give access** to pick the users and agents that may use it, as for any other secret.

**Lifetime** is how long a login lasts. It is renewed while the agent is connected, up to **Longest use**; after that
the agent signs in again and gets a new login.

## Query over MCP

An agent signed in to the gateway over MCP calls `query_database` with the dynamic secret's name and needs no database
client. See [Queries over MCP](../agent-gateway/git-databases-and-aws.md#queries-over-mcp).

## Connect with psql

> [!SELF-HOSTED]
> Agents connect through a port of your own gateway, which is part of the
> [Enterprise image](../self-hosting/enterprise.md). It is off until you turn it on.

Agents send their token over this port, so it accepts TLS only and needs a certificate that names the gateway's host.
Put `pg.crt` and `pg.key` (PEM, readable by the container's user, `65532`) in a `pg` folder next to `compose.yaml`,
add this to `compose.override.yaml`, and run `docker compose up -d`:

```yaml
services:
  net:
    ports: ["5432:5432"]
  gateway:
    environment:
      LOCKSMITH_GATEWAY_PG_LISTEN: 0.0.0.0:5432
      LOCKSMITH_GATEWAY_PG_TLS_CERT: /etc/locksmith/pg/pg.crt
      LOCKSMITH_GATEWAY_PG_TLS_KEY: /etc/locksmith/pg/pg.key
    volumes: ["./pg:/etc/locksmith/pg:ro"]
```

A database on a private address also has to be listed as an [internal service](../self-hosting/internal-services.md).

Then, on the agent's machine, after `smith login --agent`:

```sh
smith db connect payments/staging/ORDERS_DB --gateway locksmith.example.com -- psql
```

The name is `project/environment/NAME`. `environment/NAME` or `NAME` alone also work while they fit only one dynamic
secret the agent may use. Any PostgreSQL client that reads the `PG*` variables works in place of `psql`. Add
`--ca-cert ca.pem` if your own certificate authority issued the gateway's certificate.

## When a login is removed

The gateway removes a login when:

- nobody has used it for 15 minutes, or its time is up;
- the agent's session ends, the agent loses its access, or agents are paused;
- a user revokes it, or turns the dynamic secret off.

Removing a login also closes its open connections. If the database cannot be reached, Locksmith keeps trying and tells
the workspace's owners and admins. **Leases** on a dynamic secret lists who has a login now and how earlier ones
ended, and the audit log records each one. What a login created belongs to the role and stays.
