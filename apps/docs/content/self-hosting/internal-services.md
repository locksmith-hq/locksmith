---
description: Let agents use internal services, such as a Git server or an internal API, through the gateway.
nav: Internal services
runs: [self-hosted]
---

# Internal services

The gateway calls only public addresses unless you say otherwise. To let agents use services on your own network,
such as a Git server, an internal API or an MCP server on a private address, list them in one setting.

## List your internal services

Set `LOCKSMITH_INTERNAL_HOSTS` in `.env`, then run `docker compose up -d`:

```sh
LOCKSMITH_INTERNAL_HOSTS=git.corp.example, *.svc.corp.example, 10.20.0.0/16
```

Each entry is one of:

| Entry | Example | Reaches |
|---|---|---|
| Host name | `git.corp.example` | That name, at whatever private address it resolves to |
| Every name under a domain | `*.svc.corp.example` | `api.svc.corp.example`, `a.b.svc.corp.example`; not `svc.corp.example` itself |
| Address | `10.0.4.12` | That address |
| Private network | `10.20.0.0/16` | Every address in it |

Separate entries with commas. A wrong entry stops the gateway at start, and its log names the setting.

With Helm, set `gateway.internalHosts` to a list of the same entries.

Then save a binding for each service in the console as you would for a public one, with its internal address (for
example `https://git.corp.example`). Nothing else changes for agents.

## What stays blocked

- Cloud metadata addresses (`169.254.169.254`) are never reachable, whatever you list.
- Loopback (`127.0.0.1`, `::1`) and link-local addresses open only when you list the address or its network itself.
  A host name that resolves to loopback stays blocked.
- A network entry must be private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, or
  loopback and link-local as above). Public addresses need no entry, and a wide entry such as `0.0.0.0/0` is refused.
- A secret with no binding is never sent to an internal service on its first use: internal services are reached only
  through a binding someone saved.
- A sync reaches a listed internal host only when a workspace owner or admin saved its connection's settings (the
  instance address). If someone else changes them, the sync is refused until an owner or admin saves them again:
  **Save again** on the connection's row (the project's Integrations tab) does it. Upgrading from v0.1.0-beta.5 marks
  the connections that owners and admins made, so their syncs keep working.

The gateway looks up a host name once per call, checks every address it gets back, and connects only to those
addresses, so a second DNS answer cannot send the call somewhere else.

## Audit log

Every call to an internal service is in the audit log with `network: internal` next to its host.

## Internal certificates

The gateway checks https certificates against the certificates in its image. If your services use certificates from
your own certificate authority, mount a PEM file with your authority and the public ones into the `gateway` service
and point `SSL_CERT_FILE` at it, in `compose.override.yaml`:

```yaml
services:
  gateway:
    environment:
      SSL_CERT_FILE: /etc/locksmith/ca-bundle.pem
    volumes:
      - ./ca-bundle.pem:/etc/locksmith/ca-bundle.pem:ro
```

`SSL_CERT_FILE` replaces the built-in list, so the file needs the public authorities too if agents also use public
services.

The `locksmith` service sends the webhooks you add in the console. If one of them goes to an internal address, give
the `locksmith` service the same `SSL_CERT_FILE` and volume.
