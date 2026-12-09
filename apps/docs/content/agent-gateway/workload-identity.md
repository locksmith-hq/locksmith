---
description: Let CI jobs, clusters and agent platforms sign in with their own identity token, with no stored secret.
nav: Workload identity
status: beta
---

# Workload identity

A CI job, a Kubernetes pod or an agent platform can sign in to Locksmith with the identity token its platform gives
it, instead of a secret stored in its settings. An admin maps a trusted issuer, with conditions on its token's claims,
to one Locksmith agent. A workload that proves it matches gets that agent's short-lived token.

## GitHub Actions and Kubernetes

```sh tab="GitHub Actions"
# The job needs: permissions: id-token: write
smith login --workload github --policy lsw_...
```

```sh tab="Kubernetes"
# Mount a projected service account token with the policy's audience
smith login --workload kubernetes --policy lsw_... --token-file /var/run/secrets/tokens/locksmith
```

`--policy` names the trust policy (an `lsw_` handle, which is not a secret). `smith` exchanges the platform's token for
a 15-minute agent token and keeps only that token; the platform's token is never written or printed.

## Workload Authorization Grants

Agent platforms that sign Workload Authorization Grants (an IETF draft, and the MCP extension for workload identity
federation) can sign in at the gateway's OAuth token endpoint with no client registration and no stored secret. The
platform signs a short grant naming its agent; Locksmith checks it against a `wag` issuer that an admin registered and
returns a short access token for the gateway's MCP server. There is no refresh token: the platform signs a new grant
when the token runs out.

What the agent may then use is decided by Locksmith's own grants, as for any agent.

> [!NOTE]
> The draft may still change, and support is in beta.
