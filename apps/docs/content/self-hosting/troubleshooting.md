---
description: Fixes for the problems a self-hosted install runs into most often.
nav: Troubleshooting
runs: [self-hosted]
---

# Troubleshooting

Start with the state of the services and the server's log:

```sh
docker compose ps
docker compose logs locksmith
```

## Your logs

The settings, page and command in this section come with 0.2.0. On 0.1.1, read the logs with `docker compose logs`.

Logs stay on your install unless you send them somewhere. Every place they go gets the same redaction: no setting
logs a secret value, and email and IP addresses are redacted too unless `LOCKSMITH_LOG_PERSONAL_DATA=1`.

- **In the console:** owners and admins open **Administration > Diagnostics** to search the server's recent log
  events and export them as JSON lines, OpenTelemetry JSON or CSV. Each export is recorded in Activity.
- **In files:** set `LOCKSMITH_LOG_DIR=/data/logs` in `.env` for rotating files on the data volume, and
  `LOCKSMITH_LOG_FORMAT=json` for JSON on stdout. See [Settings](settings.md#logs-and-telemetry).
- **In your own tools:** set `OTEL_EXPORTER_OTLP_ENDPOINT` to your OpenTelemetry collector, or start the bundled one
  with `docker compose --profile observability up -d` and set it to `http://lgtm:4318`.
- **To follow one request:** every request ends with one `request finished` line: its route, status, `duration_ms`
  and, when it was refused or failed, `error.type`, `error.message` and `error.source` (the line of code). The answer's
  `x-request-id` header is the line's `request_id`, so search for it to find the rest. Failures of background work name
  the workspace in `org_id`.
- **For a support request:** `smith support-bundle --server https://locksmith.example.com` writes a `.tar.gz` with
  recent logs, the `smith doctor` report, versions and settings with every secret removed. Nothing is uploaded: look
  through it, then send it yourself.

## The setup link is lost

While nobody has signed in, every start of the server prints a new setup link, and the old one stops working.
Restart the server and read the log again:

```sh
docker compose restart locksmith
docker compose logs locksmith | grep setup
```

Once someone has signed up through a setup link, no new link is printed: that user owns the install. To start over
on a new install, remove it with `docker compose down -v`, which deletes all its data.

## "This Locksmith lets in invited users only"

The install lets in only its owner and the users they invite. You see this when you sign up or sign in with an email
address that has no open invite, or when nobody has used the setup link yet.

- Before the install has an owner: open the setup link from the log (see above).
- After: ask an admin to invite your email address, and open the invite link they send you. Sign up with the same
  email address the invite names.

## Sign-in does not load at first start

The sign-in service needs 30 to 60 seconds after its first start, longer on a small machine, before it answers.
Wait until `docker compose ps` shows `keycloak` as `healthy`, then reload the page. To follow it:

```sh
docker compose logs -f keycloak
```

## A user forgot their password

- **The install sends email** (`SMTP_*` set, see [Settings](settings.md)): they click **Forgot your password?** on the
  sign-in page and enter their email. The link in the email works once, for an hour.
- **No email:** an owner or admin opens **Administration > User Management**, then the user, and clicks **Make a reset
  link**. They send the link to the user themselves; it works once, for 24 hours. Admins cannot make one for an owner.
- **The only owner forgot theirs, and there is no email:** make the link on the server:

  ```sh
  docker compose exec locksmith locksmith password-reset-link you@example.com
  ```

Choosing a new password signs the user out everywhere. Each link is in Activity.

## A port is already in use

`docker compose up` fails with an error such as `port is already allocated` or `address already in use` when another
program listens on 8080, 8081 or 8180. Choose other host ports in `.env`, and change the matching address with each:

```sh
LOCKSMITH_PORT=127.0.0.1:9080
LOCKSMITH_URL=http://localhost:9080
LOCKSMITH_AUTH_PORT=127.0.0.1:9180
LOCKSMITH_AUTH_URL=http://localhost:9180
LOCKSMITH_GATEWAY_PORT=127.0.0.1:9081
LOCKSMITH_GATEWAY_URL=http://localhost:9081
```

Set the addresses before the first start: the sign-in service keeps the console address it first started with.

## The console cannot save a secret value, or sign-in fails, on a server

You opened Locksmith over plain `http://` on an address other than `localhost`. Browsers seal secret values and
sign in only on a secure origin. Serve Locksmith over https: see [Reverse proxy and TLS](reverse-proxy.md).

## The server does not start

- `set POSTGRES_PASSWORD in .env`: `.env` is missing, or has no password. See [Install with Docker Compose](quick-start.md).
- `cannot start: the key file ... does not hold a valid key`: a file in `/data/keys` was edited or cut short. Restore
  the `data` volume from your backup; the keys cannot be made again.
- The log repeats `waiting for the database (...)`: the reason is in the brackets. Check
  `docker compose logs postgres`. If you changed
  `POSTGRES_PASSWORD` after the first start, set it back: the database keeps the password it was made with.
