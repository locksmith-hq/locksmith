---
description: Which Postgres roles Locksmith uses, who holds each password, and what your own Postgres needs.
nav: Database roles
runs: [self-hosted]
since: 0.2.0
---

# Database roles

Locksmith keeps its data in one Postgres database and reaches it through a few roles, each allowed only what its job
needs. Row-level security keeps every workspace's rows apart, and the role that serves requests cannot get around it.

| Role | Logs in? | Who has the password | What it is for |
|---|---|---|---|
| The database's own user (`locksmith` in the compose bundle and the Helm chart) | Yes | You: `POSTGRES_PASSWORD` in `.env`, or the chart's `postgresql.auth` Secret | The server signs in with it when it starts, to apply migrations and set up the roles below. The admin commands (`locksmith migrate`, `password-reset-link`, `sign-in-rules reset`, `audit-login`) use it too. |
| `locksmith_owner` | **No** | Nobody: it has no password, unless you give it one yourself | Owns every table. The database's own user takes it on (`SET ROLE`) while migrating. |
| `locksmith_app` | Yes | Only the server: a random password made on first start in the `data` volume (`keys/db-app-password`), set again at every start | Serves every request. Row-level security applies to it, so it sees only the signed-in workspace's rows. |
| `audit_verifier` | Only when you turn it on | You, once: `locksmith audit-login on` prints a new random password | Reads the whole audit ledger, every workspace, for `locksmith-audit verify --db` and `locksmith-audit export`. Off by default. |

## When passwords are set

- **First start.** Before the migrations run, the server makes `locksmith_owner`, `locksmith_app` and
  `audit_verifier` with no login and no password. Then it gives `locksmith_app` the install's own random password.
- **Every start.** The server sets `locksmith_app`'s password again from the `data` volume, and checks that
  `locksmith_owner` and `audit_verifier` cannot sign in with the development passwords from Locksmith's source.
- **Upgrade from 0.1.x.** Releases up to 0.1.x left `locksmith_owner` and `audit_verifier` able to sign in with
  development passwords that anyone can read in Locksmith's source. On the first start of a newer release, the
  server takes those logins away. The compose bundle and the Helm chart need nothing from you.

Passwords reach Postgres only as SCRAM-SHA-256 hashes. No Postgres log ever holds one, even with statement logging on.

A password you gave `locksmith_owner` or `audit_verifier` yourself is kept. Only the development passwords are taken
away.

If a role still signs in with a development password the server cannot remove, the server **does not start**. The
same happens when Postgres lets a Locksmith role in without checking any password (a `trust` rule in
`pg_hba.conf`). It names the role and the statement to run as a superuser, for example:

```text
cannot start: the database role audit_verifier still logs in with the development password that is public in
Locksmith's source; run as a superuser: ALTER ROLE audit_verifier NOLOGIN PASSWORD NULL
```

## Check the audit ledger from the database

`locksmith-audit pull` checks a workspace's audit log through the API with a sign-in token and needs no database
login (see [Audit log](../agent-gateway/audit-log.md)). To check every workspace straight from the database, or to
export the ledger, give `audit_verifier` a login first:

```sh
docker compose exec locksmith locksmith audit-login on
```

It prints a `LOCKSMITH_AUDIT_DATABASE_URL=...` line once, and nowhere else. Run `locksmith-audit` with it. The image
includes `locksmith-audit`, and the URL names the `postgres` host, which only works inside the install's network:

```sh
docker compose exec -e LOCKSMITH_AUDIT_DATABASE_URL='<the URL>' locksmith locksmith-audit verify --db
```

On Kubernetes, run the same commands with `kubectl exec deploy/locksmith -c api -- ...`.

The login keeps working across restarts until you close it:

```sh
docker compose exec locksmith locksmith audit-login off
```

Run `audit-login on` again to replace the password. It needs the database's own user to be a superuser, because the
role bypasses row-level security. The bundled Postgres's user is one.

## Your own Postgres

With an external database (`postgresql.bundled: false` in the chart, or your own `DATABASE_OWNER_URL`), it must be
**Postgres 18 or later**: the schema uses `uuidv7()`, which earlier versions don't have. Turn on TLS to it: in the
chart set `postgresql.external.sslMode: require`; with your own URLs add `?sslmode=require`.

The user you give Locksmith must:

- own the `locksmith` database (and `keycloak`, for sign-in);
- have `CREATEROLE`, to make `locksmith_owner` and `locksmith_app` and set `locksmith_app`'s password;
- be able to take on `locksmith_owner` (`SET ROLE`). The roles it creates are granted to it, but on Postgres 16 and
  later check that `createrole_self_grant` includes `set`, or run `GRANT locksmith_owner TO <user> WITH SET TRUE`;
- make `audit_verifier`, which bypasses row-level security. Only a superuser can do that. On a managed database
  without one, create it yourself before the first start, as the most privileged user you have:

  ```sql
  CREATE ROLE audit_verifier NOLOGIN BYPASSRLS;
  ```

If you manage `locksmith_app`'s password yourself and set `DATABASE_URL`, the server leaves that password alone. It
still refuses to start while `DATABASE_URL`, or any Locksmith role, uses a development password.

## Network

The roles limit what a stolen login can do. They don't replace keeping Postgres off the network. The compose bundle
publishes no Postgres port. On Kubernetes, turn on the chart's `networkPolicy.enabled` (it needs a network plugin
that enforces policies), so that only the server and sign-in can reach the bundled Postgres.

## Design

Before 0.2.0, the migrations made all three roles with development passwords written in Locksmith's source. Anyone
who could reach Postgres could sign in as `locksmith_owner`, which owns every table, or as `audit_verifier`, which
reads every workspace's audit log. That includes another container on the compose network, or any pod in the cluster
while the network policy is off. Secret values stay encrypted, but the owner role could still rewrite or delete
rows, including audit history.

The design follows least privilege:

- **A role that never needs to sign in has no login.** Nothing of Locksmith's logs in as `locksmith_owner`, so it gets
  no password to leak. Migrations reach it through the database's own user, whose password you already hold for Postgres itself.
- **Every password that exists is random, per install, and has one holder.** `locksmith_app` belongs to the server
  alone. The `audit_verifier` password is made only when you ask for it and is shown only to you.
- **The broadest read access is off until asked for.** `audit_verifier` bypasses row-level security, so it is
  closed by default. The everyday check (`locksmith-audit pull`) goes through the API, where workspace permissions
  apply.
- **Fail closed.** A development password that still works stops the server, instead of producing a warning that is
  easy to miss.
