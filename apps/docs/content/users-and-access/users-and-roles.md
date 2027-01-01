---
description: Invite users, choose their workspace and project roles, block their agents and remove them.
nav: Users and roles
---

# Users and roles

Every user of a workspace has one workspace role: Owner, Admin or Member. **Administration > User Management** lists the
users and the open invites. Open a user to see their projects, groups and agents.

CI jobs and servers are not users. Give each one a [service
account](../reference/api-keys.md#keys-for-a-service-account).

## Invite users

1. Open **Administration > User Management** and choose **Invite users**.
2. Type or paste email addresses. From 0.2.0, one send takes up to 50; in 0.1.1 you invite one user at a time.
3. Under **Access**, pick a **Workspace role** for everyone, or choose **Per user** to set each one.
4. Choose **Send invite**, then copy the links the result shows. They are not shown again.

A link works once, for 7 days, and only for a user who signs in with the invited address. A workspace sends at most 100
invites a day.

Until an invite is accepted, its row has **New invite link**, which ends the old link, and **Cancel invite**.

> [!SELF-HOSTED]
> Locksmith emails the link when the install [sends email](../self-hosting/settings.md#email-optional). Without email,
> send the link yourself.

## Workspace roles

| | Owner | Admin | Member |
|---|---|---|---|
| Create projects, connect their own agents, share a secret by link | Yes | Yes | Yes |
| Manage every project, production included | Yes | Yes | No |
| Invite and remove members and admins, and change their roles | Yes | Yes | No |
| Pause all agents, block an agent, answer any agent's held call | Yes | Yes | No |
| Manage MCP servers, service accounts and connections for the whole workspace | Yes | Yes | No |
| Read all activity and the audit log | Yes | Yes | No |
| Change workspace settings and notification rules | Yes | Yes | No |
| Tighten the sign-in rules | Yes | Yes | No |
| Loosen the sign-in rules | Yes | No | No |
| Turn the workspace's policies on or off | Yes | No | No |
| Make, change and remove owners | Yes | No | No |
| Delete the workspace | Yes | No | No |

A workspace always keeps at least one owner.

To change a role, pick another one in the **Role** column, or choose **Change role** in the user's menu to compare the
roles first. Making someone an admin or an owner asks for a [2FA code](../sign-in/two-factor-authentication.md). Every
owner is told when a role changes.

A workspace on Business or Enterprise can give a member one more role with chosen permissions: see [Custom roles](custom-roles.md).

## Project roles

A role in one project is Admin, Developer or Viewer. [Projects and
environments](../secrets/projects-and-environments.md#who-can-see-a-project) says what each may do.

- **Self-hosted, free image:** there are no project roles to give. Every member works in every project, and [production
  access](../secrets/projects-and-environments.md#production-access) still limits who uses production.
- **Team, Business and Enterprise:** a member opens only the projects they were given, directly or through a [group](groups.md).
  The user who creates a project becomes its Admin.

Workspace owners and admins open every project as its Admin.

### Give a project role

A project role is part of Team, Business and Enterprise.

1. Open the project's secrets, then **Access > Members**, and choose **Add member**.
2. Pick a user or a group, and the **Role in this project**.
3. Choose **Add to project**.

You can also choose projects and groups in **Invite users**, and users and groups in the **Access** step of **New
project**. When a user has several roles in a project, the highest counts.

## Block a user's agents

In the user's menu, choose **Block agents** and for how long. Every agent they connected is refused within 10 seconds,
and they can't connect a new one. They still sign in themselves. **Unblock agents** ends it.

## Remove a user

In the user's menu, choose **Remove from workspace**. They lose access to every project at once, and the agents they
connected are deleted with their sessions and access. You can invite them again later; they then connect their agents
again.

To remove users when they leave your company's directory, use [SCIM
provisioning](../sign-in/single-sign-on.md#scim-provisioning).

> [!NOTE]
> The values a user knew before they left are still valid at the services they belong to. Replace the ones that matter.

## Help a user who can't sign in

On the user's page, an owner or admin can choose **Give a sign-in pass** for a user who can't get their [2FA
code](../sign-in/two-factor-authentication.md#lost-access), and, on a self-hosted install, **Make a reset link** for a
forgotten password.

## More than one workspace

> [!CLOUD]
> A user can be in many workspaces, each with its own users, projects and plan. Create one from the workspace switcher.
> Locksmith Cloud limits how many workspaces one user may create, the first one from sign-up included. Workspaces you
> joined by invite don't count, and deleting one you created makes room.

A self-hosted install has one workspace.
