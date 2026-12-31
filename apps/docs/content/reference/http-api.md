---
description: The Locksmith HTTP API: where to get its OpenAPI description, how requests sign in, errors, paging and versions.
nav: HTTP API
---

# HTTP API

Everything the console does goes through the Locksmith HTTP API, and scripts and CI can call it too. The API is
described by an OpenAPI 3 document, which is the reference for every route, parameter and response. This page says
how to get it and what every route has in common.

No route ever returns a secret value. A value can be written as a new version, sealed on your side first; reading
one goes through the [gateway](../agent-gateway/how-it-works.md) or `smith`.

## Get the OpenAPI document

- **From your install:** `GET /openapi.json` on the server, the same address as the console. It describes the version
  that is running.

  ```bash
  curl -s https://locksmith.example.com/openapi.json -o locksmith-openapi.json
  ```

- **From the repository:**
  [`services/control-plane/openapi.json`](https://github.com/locksmith-hq/locksmith/blob/main/services/control-plane/openapi.json).
  A test fails when it differs from the code, so it always matches its commit. Take it from the tag of your release.

Load the document into any OpenAPI tool to browse it or generate a client.

## Sign in

Send a bearer token in the `Authorization` header:

```bash
curl -s https://locksmith.example.com/v1/projects \
  -H "Authorization: Bearer $LOCKSMITH_API_KEY"
```

- **Your own script or tool** uses an [API key](api-keys.md) (from 0.2.0). It acts as you, in one workspace, with the
  access you gave it.
- **A pipeline or a server** acts as a [service account](api-keys.md#keys-for-a-service-account) (from 0.2.0), with the
  account's API key or with its platform's identity token, traded for a 15-minute token.
- **A signed-in user** uses an access token from the install's sign-in issuer (OIDC). A request acts in the workspace it
  names in the `X-Locksmith-Org` header (its public id, `org_...`). A request that names none acts in the user's default
  workspace (the one they last switched to in the console, or set with `PUT /v1/me/workspace`), or another they belong
  to. A user in no workspace gets `409` with the problem type `no-workspace`.
- **An agent in a CI job or another workload** signs in with its platform's identity token and gets a short-lived agent
  token for the gateway. See [Workload identity](../agent-gateway/workload-identity.md).

## Errors

An error is an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem: `Content-Type: application/problem+json`,
with a stable `type`, a `title` and a `detail`. An error never echoes the request body. Something you cannot see is
`404`, as if it did not exist.

## Rate limits

From 0.2.0, a caller that sends too many requests gets `429` with the problem type `too-many-requests`, and the seconds
to wait in `Retry-After`. On a self-hosted install the limit is 1,200 requests a minute for each token, and you can
change it with [`LOCKSMITH_RATE_LIMIT_PER_TOKEN`](../self-hosting/settings.md).

## Paging

A list takes `limit` and `cursor`. A page holds `items` and, when there are more, a `next` cursor: pass it as
`cursor` to get the next page.

## Repeat a write safely

From 0.2.0, a new secret version takes a `client_ref`, your own name for that write. Send the same name again after a
lost answer: you get the first write back and nothing is stored twice.
`GET .../secrets/{secret_id}/writes/{client_ref}` says whether it is `saved`, `waiting_for_approval` or `not_applied`.

## Versions

Routes are under `/v1`. The document's `info.version` is the release of the server that serves it. While Locksmith is
in beta (releases below 1.0), a release can change a route; the [release notes](releases.md) list every change.

Routes under `/internal` are for Locksmith's own services, such as the gateway, and are not part of the public API.
