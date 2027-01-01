---
description: Put users in groups, and give a whole group its role in a project.
nav: Groups
plans: [team, business, enterprise]
---

# Groups

A group is a named set of users who get access together. Give the group a role in a project once, and every user in it
has that role for as long as they are in the group.

Group managers, archiving and a page for each group come with 0.2.0.

## Create a group

1. Open **Administration > User Management > Groups** and choose **New group**.
2. **Details:** enter a **Name** and, if you like, a **Description**.
3. **Members:** pick users. Each one is a **Member** or a **Group manager**.
4. **Review**, then **Create group**.

A new group gives no access yet.

## Give the group a project

On the project's **Access > Members** tab, choose **Add member**, pick the group, set the **Role in this project** and
choose **Add to project**. The project's admins do this.

A user can have a role of their own in the same project, and others through more groups. The highest counts.

The group's page lists its projects with the role it gives in each. That role does not open production: a member also
needs [production access](../secrets/projects-and-environments.md#production-access).

## Roles in a group

| | Member | Group manager | Workspace owner or admin |
|---|---|---|---|
| Gets the group's access | Yes | Yes | Has every project already |
| Adds and removes members | No | Yes | Yes |
| Renames the group | No | Yes | Yes |
| Makes group managers | No | No | Yes |
| Archives or deletes the group | No | No | Yes |

A group manager can add only users who already have what the group gives, so nobody uses a group to pass on more access
than its members hold. When a rule on an MCP server limits the group, only an owner or admin can take a user out of it,
because leaving would lift the rule.

## Archive or delete a group

Both are in the menu of the group's page:

- **Archive group** keeps its users and roles and gives nobody access until you choose **Restore group**.
- **Delete group** removes it with the roles it holds. Its users stay in the workspace.

Archived groups are under **Archived** on the **Groups** tab.

## Groups from your directory

With [SCIM provisioning](../sign-in/single-sign-on.md#scim-provisioning), your company's directory creates groups and
decides their names and members. Such a group shows **From your company's directory**: you choose its projects in
Locksmith and change its users in the directory. It has no group managers.

## Groups in other places

- [Changes to secrets and agents' calls](change-approvals.md) can wait for the users of a group you choose.
- Rules on [MCP servers](../agent-gateway/mcp-servers.md) can name a group.

## After the plan ends

A workspace that leaves Team keeps its groups and the access they gave. You can still take users out and remove a
group's roles, but you can't create groups or give them more.
