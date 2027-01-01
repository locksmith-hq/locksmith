---
description: Define a role from a list of permissions, and give it to members, with an end date if you want one.
nav: Custom roles
plans: [business, enterprise]
since: 0.2.0
---

# Custom roles

A custom role is the Member role plus the permissions you pick. Use one for an auditor who reads activity, for example,
without making them an admin. A role only adds, and a member has at most one.

Workspace owners and admins manage roles in **Administration > User Management > Roles**. The same tab shows what Owner,
Admin and Member may do.

## Create a role

1. Choose **New role**. You enter a [2FA code](../sign-in/two-factor-authentication.md) before it is saved.
2. **Details:** under **Start from**, pick **A blank role**, **Auditor**, **Billing manager**, **Security responder** or
   **Agent operator**. Give the role a name.
3. Under **Projects**, choose what it opens: **Only the projects they are added to**, **Every project, as Viewer**, or
   **Every project, as Developer**.
4. Tick its permissions in the steps **Workspace**, **Agents** and **Security**. **Sensitive** marks the ones to give
   with care, and some bring others with them.
5. Choose **Create role**.

A workspace can have 50 custom roles.

## Give a role

In the role's menu, choose **Give to a user** and pick a member. Set a **Last day** if they need it for a while: it
stops by itself at the end of that day. You can also pick the role in the **Role** column of the **Users** tab.

Owners and admins can't have a custom role, because they can already do everything one gives. A member who becomes an
admin loses theirs.

Open a role to see who has it, who gave it and until when. **Take away** ends it at once.

## Permissions a role can have

| Area | A role can let a member |
|---|---|
| Workspace | Rename the workspace and change its defaults, manage notification rules, see and export a self-hosted server's logs |
| Users | See users and open invites, invite members, remove members, manage groups |
| Agents | See every agent's activity, stop agents, manage agent identities, answer held calls |
| MCP servers | Set rules and review tools |
| Secrets | Issue and revoke certificates, see and revoke share links, restore deleted projects |
| Audit log | Read all activity and the audit log |
| Identity | See the setup of single sign-on, provisioning, domains and audit streaming |
| Security | See decoys and the security pages, plant decoys, tune detections |
| Billing | See or manage the plan and invoices |

The rest stays with owners and admins, such as changing roles, sign-in rules, the IP allowlist, single sign-on,
bindings, connections, service accounts, secret scanning, other users' API keys and exporting the workspace. No role
manages a project as its Admin everywhere.

A user with a role can't go past it. They remove only members who have nothing they lack, and they can't change a group
that reaches more than they do.

## Change or delete a role

A change counts from the next click of everyone who has the role. **Delete** makes them plain members at once.

When a new version of Locksmith adds a permission that roles can have, the role shows **new permission**. It gives
nothing until you tick it.

Every owner is told, in the inbox and by email, when a role is created, changed, deleted, given or taken away. No
notification rule turns that off.

## After the plan ends

Existing roles keep working. You can take them away and delete them, but not create, change or give one.
