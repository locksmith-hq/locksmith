---
description: The words Locksmith uses, from workspace to audit log, and how they relate.
nav: Concepts
---

# Concepts

## Workspaces, projects and environments

A **workspace** holds everything a team shares: its users, projects, agents and audit log. Every user has a personal
workspace, and a company workspace can hold many users.

A **project** holds the secrets of one app or service. Each project has **environments**, such as development,
staging and production, and every secret has a value per environment. New projects get default environments.

## Secrets

A **secret** is a named value, such as `STRIPE_KEY`, in one project and environment. Every change makes a new
**version**. Values are sealed before they leave your browser or machine, and only the gateway can open them.

## Users and roles

A **user** signs in to the console. Their **role** in the workspace (owner, admin or member) and in each project
(viewer, developer or admin) says what they can see and change. A user can be given access to single secrets, whole environments or whole projects.

## Agents

An **agent** is a program that works for a user or a service: Claude Code, Cursor, a CI job. It has its own identity
in Locksmith and never receives secret values. Agents connect by signing in through the console, by an enrollment
secret, or as a CI or cluster workload with no stored secret.

A user's agents belong to their membership. When a user leaves a workspace or is removed from it (by an owner or
admin, or by your identity provider through SCIM), the agents they connected there are deleted with their sessions and
access, and each deletion is written to the audit log. A service agent belongs to the workspace and stays.

## Grants and bindings

A **grant** says which secrets an agent, a user or a group may use. A **binding** says where a secret may be sent:
the host it belongs to, and how it is attached to a request (a header, basic auth or a query parameter). An agent
can only use a granted secret, and only towards its bound host.

## Sessions

A **session** is a bounded period in which an agent may act: it has scopes (`run`, `git`, `http`, `db`, `aws`), a
lifetime, and it can be revoked at once.

## Audit log

The **audit log** records every use of a secret and every change to access. It is append-only and hash-chained, so a
removed or altered entry is detected when you verify it.

## Glossary

| Term | Meaning |
|---|---|
| `lsk_` token | An opaque placeholder an agent holds instead of a key. It works only through the relay, only for its hosts. |
| Relay | The gateway making a call for the agent and attaching the key on the way. |
| Delegation | The gateway issuing a short-lived credential (for example AWS STS) instead of the long-lived key. |
| Seal | Encrypting a value in the browser or on your machine so only the gateway can open it. |
| Workload identity | A CI job or pod proving who it is with its platform's token, instead of a stored secret. |
