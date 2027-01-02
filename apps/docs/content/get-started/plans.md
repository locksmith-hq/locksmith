---
description: Every Locksmith feature by plan (Free, Team, Business and Enterprise), and what each needs on your own server.
nav: Plans
---

# Plans

Free is the whole open-source core. Team adds features for sharing and control in a team. Business adds what a
company with a user directory and a SIEM needs, and Enterprise adds the rest. Each plan has everything in the one before
it.

| | Free | Team | Business | Enterprise |
|---|---|---|---|---|
| On your own server | Yes, with no limits | Its features come with the Enterprise licence | Its features come with the Enterprise licence | Yes, in the [Enterprise image with a licence](../self-hosting/enterprise.md) |
| In Locksmith Cloud, once it opens | Three projects with three environments each, and up to three users | Yes | Yes | Yes |

Locksmith Cloud is [not open yet](locksmith-cloud.md), and prices are not published. Its limits
are on the [pricing page](https://www.withlocksmith.com/pricing/). Reading, writing, unlocking and
exporting secrets never depend on a plan. Only a [renewal that is not paid](#when-a-renewal-is-not-paid) stops writing,
in Locksmith Cloud.

A feature marked 0.2.0 comes with that release. The [Releases](../reference/releases.md) page names the latest one.

## In every plan

| Feature | From |
|---|---|
| [Projects, environments](../secrets/projects-and-environments.md) and [secrets with versions](../secrets/add-and-edit-secrets.md) | |
| [Running commands with secrets](../secrets/run-with-secrets.md), and the [`smith` command line](../reference/cli.md) | |
| [Share links](../secrets/share-links.md) | |
| [Sync to other systems](../secrets/sync-to-other-systems.md), such as GitLab and Vercel | |
| [Sync to Kubernetes](../secrets/kubernetes-sync.md) | 0.2.0 |
| [Secret scanning](../secrets/secret-scanning.md) of repositories, CI logs and agent transcripts | 0.2.0 |
| [Access requests](../secrets/access-requests.md) for secrets, environments and MCP servers | 0.2.0 |
| The agent gateway: [HTTP relay](../agent-gateway/http-relay.md), [MCP servers](../agent-gateway/mcp-servers.md), [Git, PostgreSQL and AWS](../agent-gateway/git-databases-and-aws.md) | |
| [SSH](../agent-gateway/ssh.md) and [Google Cloud](../agent-gateway/git-databases-and-aws.md) through the gateway | 0.2.0 |
| [Limits on what an agent can do](../agent-gateway/limits-and-approvals.md), and approving your own agents' calls | 0.2.0 |
| [Sessions](../agent-gateway/sessions.md), and stopping an agent at once | |
| [Workload identity](../agent-gateway/workload-identity.md) for CI jobs and pods | |
| [Service accounts and API keys](../reference/api-keys.md) | 0.2.0 |
| [Audit log](../agent-gateway/audit-log.md), with verification and export to a file | |
| [Encryption and signing keys (KMS)](../self-hosting/kms.md) | |
| [Certificates](../self-hosting/certificates.md): your own authorities, issuing and revoking | |
| [Users and workspace roles](../users-and-access/users-and-roles.md) | |
| [Email and password, Google and GitHub sign-in](../sign-in/providers.md) | |
| [Two-factor authentication (2FA)](../sign-in/two-factor-authentication.md) | |
| [Notifications](../users-and-access/notifications.md) in the inbox and by email | |

## Added by Team

| Feature | From |
|---|---|
| [Single sign-on (SSO)](../sign-in/single-sign-on.md) | |
| [Groups](../users-and-access/groups.md) and [project roles](../users-and-access/users-and-roles.md#project-roles) | |
| [Approval before a secret changes](../users-and-access/change-approvals.md) | 0.2.0 |
| [Choosing who approves agents' calls](../users-and-access/change-approvals.md#choose-who-approves-agents-calls) | 0.2.0 |
| [Secret rotation](../secrets/secret-rotation.md) for AWS access keys and PostgreSQL passwords | 0.2.0 |
| [Point-in-time recovery](../secrets/point-in-time-recovery.md) of a project | 0.2.0 |
| [IP allowlist](../sign-in/ip-allowlist.md) | 0.2.0 |
| [Security monitoring](../users-and-access/security-monitoring.md): decoy secrets and the alert for guessed 2FA codes | |
| [Certificate expiry alerts](../self-hosting/certificates.md#expiry-alerts-team) | |
| [Limits for authorized AI apps](authorize-an-app.md) | 0.2.0 |
| [Slack and Microsoft Teams alerts](../users-and-access/notifications.md#slack-and-microsoft-teams), in Locksmith Cloud only | |

## Added by Business

| Feature | From |
|---|---|
| [SCIM provisioning](../sign-in/single-sign-on.md#scim-provisioning) | |
| [Custom roles](../users-and-access/custom-roles.md) | 0.2.0 |
| [Approval policies](../users-and-access/change-approvals.md#approval-policies) with several approvals and steps | 0.2.0 |
| [Audit streaming](../self-hosting/audit-streaming.md) to your SIEM | |

## Added by Enterprise

| Feature | From |
|---|---|
| [MCP server requests, stewards and held tool calls](../agent-gateway/mcp-servers.md) | |
| [Approval of changes by authorized AI apps](authorize-an-app.md) | 0.2.0 |
| [Dynamic secrets](../secrets/dynamic-secrets.md) for PostgreSQL, on your own server only | 0.2.0 |
| [Security response](../users-and-access/security-monitoring.md#automatic-quarantine): probing alerts, webhooks and automatic quarantine | |
| [Outside certificate roots](../self-hosting/certificates.md#outside-roots-enterprise) | |
| [Linked workspaces](../users-and-access/linked-workspaces.md), in Locksmith Cloud only | |

## When a plan ends

The workspace is on Free again, and nothing is deleted. Secrets stay readable and exportable. Checks that were on, such
as an IP allowlist or an approval before a secret changes, stay on until you turn them off. Each feature's page says
what still works.

## When a renewal is not paid

In Locksmith Cloud, a renewal that is declined three times, or is still unpaid when the payment provider stops trying,
locks the workspace until it is paid. Nothing can be added or edited in it, secrets included, and its agents stop. You
can still sign in, unlock, read and export your secrets, revoke access, remove members and delete the workspace. The
lock itself deletes nothing, and paying ends it.
