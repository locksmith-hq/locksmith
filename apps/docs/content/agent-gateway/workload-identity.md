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

First say which job or pod to trust: open the project under **Secret Management**, then **Access > Machine identities**,
and choose **Add machine identity**. Pick GitHub Actions or Kubernetes, the agent it signs in as, and the repository and
branch, or the cluster's issuer and the service account. What it may use is what that agent may use.

`GET /v1/workload-identities` lists each one with its `handle`, which starts with `lsw_`. Set
`LOCKSMITH_CONTROL_PLANE_URL` and `LOCKSMITH_GATEWAY_URL` where the job runs, then sign in with the handle:

```sh tab="GitHub Actions"
# The job needs: permissions: id-token: write
smith login --workload github --policy lsw_...
```

```sh tab="Kubernetes"
# Mount a projected service account token with the policy's audience
smith login --workload kubernetes --policy lsw_... --token-file /var/run/secrets/tokens/locksmith
```

`--policy` names the machine identity by its handle, which is not a secret. `smith` exchanges the platform's token for
a 15-minute agent token and keeps only that token; the platform's token is never written or printed.

> [!NOTE]
> An agent never gets a secret's value. A job that needs the values themselves signs in as a service account: see
> [Run with secrets](../secrets/run-with-secrets.md#in-a-ci-job-or-on-a-server).

## Workload Authorization Grants

Agent platforms that sign Workload Authorization Grants (an IETF draft, and the MCP extension for workload identity
federation) can sign in at the gateway's OAuth token endpoint with no client registration and no stored secret. The
platform signs a short grant naming its agent; Locksmith checks it against a `wag` issuer that an admin registered and
returns a short access token for the gateway's MCP server. There is no refresh token: the platform signs a new grant
when the token runs out.

What the agent may then use is decided by Locksmith's own grants, as for any agent.

An access token asked for with a `resource`, such as `https://<gateway>/mcp`, works only at that MCP server. The gateway
refuses it everywhere else. Without a `resource`, the token works on the whole gateway. Each grant works once.

### Claude Tag

From 0.2.0, agents of Claude Tag can sign in too. Every Claude Tag customer has the same issuer, so Locksmith also needs
to know which organization is yours. Agents of any other organization are refused.

1. In Locksmith, open **Agent Gateway > Agents > Agent platforms** and choose **Add platform**. Enter the issuer URL
   `https://identity.anthropic.com/agents` and your Claude organization ID, then pick the default access.
2. The page now shows a **Token endpoint** and an **Issuer URL**. The issuer URL ends in your Locksmith workspace's ID,
   so a grant made for it can sign in to no other workspace.
3. In Claude Tag's admin settings, connect an authorization server with those two values. Under **Allowed API hosts**, add
   your gateway's host.
4. To limit the token to one MCP server, enter that server's address as the **Resource**.

A platform that gives each customer an issuer of their own, such as Claude Managed Agents, needs no organization ID.

> [!NOTE]
> The draft may still change, and support is in beta.
