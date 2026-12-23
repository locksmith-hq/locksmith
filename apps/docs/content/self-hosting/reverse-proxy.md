---
description: Serve Locksmith on your own https addresses behind a reverse proxy.
nav: Reverse proxy and TLS
runs: [self-hosted]
---

# Reverse proxy and TLS

On `localhost` the compose bundle works as it is. On any other address, put Locksmith behind a reverse proxy that
serves https.

## Why https

The console seals each secret value in the browser before it leaves the page, and sign-in uses the browser's
cryptography too. Browsers allow both only on a secure origin: an `https://` address, or `localhost`. On a plain
`http://` address other than `localhost` the console cannot save a secret value and sign-in fails. The sign-in service
also refuses plain http from addresses outside private networks.

## Addresses

Locksmith has three public addresses. Users open one of them, the console; the browser reaches sign-in on its own, and
agents call the gateway. Give each its own host name, for example:

| Address | Example | Container port | Setting in `.env` |
|---|---|---|---|
| Console and API | `https://locksmith.example.com` | 8080 | `LOCKSMITH_URL` |
| Sign-in | `https://auth.example.com` | 8180 | `LOCKSMITH_AUTH_URL` |
| Gateway | `https://gateway.example.com` | 8081 | `LOCKSMITH_GATEWAY_URL` |

Set them in `.env` before the first start:

```sh
LOCKSMITH_URL=https://locksmith.example.com
LOCKSMITH_AUTH_URL=https://auth.example.com
LOCKSMITH_GATEWAY_URL=https://gateway.example.com
```

The plain ports are published on this machine only (`127.0.0.1`) by default, so they are reached through the proxy
alone. If the proxy runs on another machine, publish them where it can reach them, for example
`LOCKSMITH_PORT=10.0.0.5:8080`, and keep them off the internet.

Then run `docker compose up -d`.

- The sign-in service is set up for `LOCKSMITH_URL` on its first start and keeps that address afterwards. Choose the
  console's final address before the first start.
- `LOCKSMITH_GATEWAY_URL` is the address agents use. The server itself calls the gateway inside the compose network
  (`LOCKSMITH_GATEWAY_INTERNAL_URL`, already set to `http://gateway:8081`), so the public address need not be
  reachable from the `locksmith` container.
- Agents that use the gateway's MCP endpoint need its host name allowed: add
  `LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS: gateway.example.com` to the `gateway` service in `compose.override.yaml`, or
  `/mcp` answers "Host header is not allowed". From 0.1.1 the gateway accepts the host of `LOCKSMITH_GATEWAY_URL` by
  itself, and the setting is needed only for other names.

The proxy must pass the original host and send `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`: the
sign-in service builds its links from them.
Locksmith also limits requests per client address (see the `LOCKSMITH_RATE_LIMIT_*` settings), and behind a proxy it
takes that address from the right-most `X-Forwarded-For` entry. A proxy that sends none leaves requests unlimited by
address. An [IP allowlist](../sign-in/ip-allowlist.md) and an agent's own IP allow-list use the same address, so with
either one the server's port must be reachable through the proxy only. When `X-Forwarded-For` does not end with the
caller (two proxies in a row), name the header that has the address in `LOCKSMITH_CLIENT_IP_HEADER`. Set it too when
your proxy reaches the server from `100.64.0.0/10`, as in some clusters: users of an overlay VPN come from that range
as well, so without it both lists use the proxy's own address.

### HSTS

When `LOCKSMITH_URL` starts with `https://`, the server sends `Strict-Transport-Security: max-age=31536000` with the
console and the API, so browsers use https for that host only, for a year. It sets no `includeSubDomains` and no
`preload`: add those at your proxy only if every host under your domain serves https. Set `LOCKSMITH_HSTS: "0"` under
the `locksmith` service to stop sending it, for example when your proxy sets the header itself.

## Caddy

Caddy gets and renews certificates by itself and sends the forwarded headers by default. A `Caddyfile`:

```caddy
locksmith.example.com {
	reverse_proxy 127.0.0.1:8080
}

auth.example.com {
	# The sign-in service's admin console is for this machine only: Locksmith reaches it inside the compose network.
	respond /admin* 404
	reverse_proxy 127.0.0.1:8180
}

gateway.example.com {
	reverse_proxy 127.0.0.1:8081
}
```

## nginx

Bring your own certificates (for example from your ACME client). One `server` block per address; the other two are the
same with their host name, certificate and port.

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name auth.example.com;

    ssl_certificate     /etc/ssl/auth.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/auth.example.com/privkey.pem;

    # The sign-in service's admin console is for this machine only: Locksmith reaches it inside the compose network.
    location /admin {
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:8180;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
        # Sign-in responses carry large headers.
        proxy_buffer_size 128k;
        proxy_buffers 4 256k;
    }
}

server {
    listen 80;
    server_name locksmith.example.com auth.example.com gateway.example.com;
    return 301 https://$host$request_uri;
}
```

For the gateway, also add `proxy_buffering off;` and `proxy_read_timeout 1h;` so streamed MCP responses reach agents
as they are sent.

## Live updates

The console refreshes itself when something changes: each open tab keeps one request to `/v1/live/stream` open, and the
server sends a line on it at least every 15 seconds. The Caddy and nginx examples above need nothing more, because the
server asks the proxy not to buffer that answer. Another proxy must pass it on as it is sent, without buffering or
compressing it, and must allow a response to be silent for longer than 15 seconds.

When the stream cannot get through, the console shows "Live updates are off" at the top. Everything else keeps working,
and a page reads again when it is opened or when you press that button.

## Other proxies and load balancers

Any proxy works when it terminates TLS, passes the `Host` header and sends the three `X-Forwarded-*` headers. Answer
paths under `/admin` on the sign-in address with 404, as the examples above do. Do not
cache responses from any of the three addresses.
