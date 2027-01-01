---
description: The words Locksmith uses, from workspace to audit log, and how they relate.
nav: Concepts
---

# Concepts

## Workspaces, projects and environments

A **workspace** holds everything a team shares: its users, projects, agents and audit log. Signing up makes your
first workspace, and you can invite users to it at any time. A user can belong to many workspaces.

A **project** holds the secrets of one app or service. Each project has **environments**, such as development,
staging and production, and every secret has a value per environment. A new project starts with the
workspace's default environments. See [Projects and environments](../secrets/projects-and-environments.md).

## Secrets

A **secret** is a named value, such as `STRIPE_KEY`, in one project and environment. Every change makes a new
**version**. Values are sealed before they leave your browser or machine, and only the gateway can open them.

## Users and roles

A **user** signs in to the console. Their **role** in the workspace (owner, admin or member) and in each project
(viewer, developer or admin) says what they can see and change. A user can be given access to single secrets, whole
environments or whole projects. See [Users and roles](../users-and-access/users-and-roles.md).

A [group](../users-and-access/groups.md) gives access to several users at once (Team), and a
[custom role](../users-and-access/custom-roles.md) holds the permissions you pick (Business and Enterprise).

## Agents

An **agent** is a program that works for a user or a service: Claude Code, Cursor, a CI job. It has its own identity
in Locksmith and never receives secret values. Agents connect by signing in through the console, by an access key
(also called an enrollment secret), or as a CI or cluster workload with no stored secret. See
[Connect an agent](connect-an-agent.md).

A user's agents belong to their membership. When a user leaves a workspace or an owner or admin removes them, the
agents they connected there are deleted with their sessions and access, and each deletion is written to the audit log.
An **agent identity** is an agent with no user behind it, such as a scheduled job. It belongs to the workspace and stays.

## Service accounts and API keys

Both are there from 0.2.0.

A **service account** is the identity of a CI job, a server or Terraform. It belongs to the workspace, so it goes on
working whoever leaves. It is not an agent: a job signed in as a service account can read the values it was given, where
an agent never can. See [Run with secrets](../secrets/run-with-secrets.md#in-a-ci-job-or-on-a-server).

An **API key** lets a script call the HTTP API, as you or as a service account, with only the access you choose. See
[API keys](../reference/api-keys.md).

## Connections and syncs

A **connection** is Locksmith's sign-in to another system, such as GitHub or AWS, for the whole workspace or for one
project. A **sync** uses it to keep an environment's secrets the same in that system. See
[Sync to other systems](../secrets/sync-to-other-systems.md).

## Grants and bindings

A **grant** says which secrets an agent, a user or a group may use. A **binding** says where a secret may be sent:
the host it belongs to, and how it is attached to a request (a header, basic auth or a query parameter). An agent
can only use a granted secret, and only towards its bound host.

## Access requests and approvals

An **access request** asks for access you or your agent lack, with a reason and a length. Someone who may give the access
answers, and it ends by itself. From 0.2.0. See [Access requests](../secrets/access-requests.md).

An **approval** is a user's yes to one thing that waits: a call an agent wants to make, or a change to a secret. See
[Limits and approvals](../agent-gateway/limits-and-approvals.md) and
[Change approvals](../users-and-access/change-approvals.md).

## Sessions

A **session** is a bounded period in which an agent may act: it has scopes (`run`, `git`, `http`, `db`, `aws`), a
lifetime, and it can be revoked at once. You start one on your machine with `smith session start`.

In the console, a session is one conversation of an agent and what it did through the gateway, from 0.2.0. See
[Sessions](../agent-gateway/sessions.md).

## Audit log

The **audit log** records every use of a secret and every change to access. It is append-only and hash-chained, so a
removed or altered entry is detected when you verify it.

## Glossary

| Term | Meaning |
|---|---|
| `lsk_` token | An opaque placeholder an agent holds instead of a key. It works only through the relay, only for its hosts. |
| Relay | The gateway making a call for the agent and attaching the key on the way. |
| Delegation | The gateway signing a request, or issuing a short-lived credential (for example AWS STS), instead of giving out the long-lived key. |
| Seal | Encrypting a value in the browser or on your machine so only the gateway can open it. |
| Workload identity | A CI job or pod proving who it is with its platform's token, instead of a stored secret. |
