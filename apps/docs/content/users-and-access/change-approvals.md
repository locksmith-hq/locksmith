---
description: Make secret changes wait for approval, choose who approves agents' calls, and ask for several approvals.
nav: Change approvals
plans: [team, business, enterprise]
since: 0.2.0
---

# Change approvals

In the environments you choose, a change to a secret waits until another user approves it. You can also choose who
approves the calls of agents there.

| | Plan |
|---|---|
| One approval before a secret changes, and choosing who approves | Team, Business, Enterprise |
| Choosing who approves agents' calls | Team, Business, Enterprise |
| [Approval policies](#approval-policies): several approvals in steps, required reasons, emergency bypass | Business, Enterprise |

To ask for access to a secret instead, see [Access requests](../secrets/access-requests.md), in every plan.

## Ask for approval in an environment

Workspace owners and admins do this.

1. Open the project's secrets, then **Access > Approvals**, and choose **Choose environments**.
2. Turn on the switch beside each environment. It is saved at once.
3. Choose **Approvers** beside an environment to say who approves there: **Project admins**, or **Specific users and
   groups** who have a role in the project. Workspace owners and admins always can.

From then on a new value, a restored version, a rename and a delete wait. A scheduled
[rotation](../secrets/secret-rotation.md) does not. Agents and apps use the current value until the change is approved.

While the environment asks for approval, nobody can delete it or its project, or import secrets into it.

## Approve or decline a change

The users who can approve hear of a change in their inbox and by email. On the **Approvals** tab, choose **Approve** or
**Decline**, with a note if you like. Approving makes the change at once.

You see who asked, which secret and what kind of change. You never see the value: it stays sealed, and Locksmith can't
read it either. Ask the user who made it if you need to check it.

- You can't approve your own change, unless you are a workspace owner.
- A secret has one waiting change at a time.
- A change that nobody answers closes after 7 days. Until then the user who asked can take it back with **Withdraw** in
  its menu.
- If the secret changed in the meantime, the change shows **Out of date** and has to be asked for again.

## Choose who approves agents' calls

By default a user approves the calls of their own agents, unless an owner or admin set the limit that makes them wait.
See [Limits and approvals](../agent-gateway/limits-and-approvals.md) for what makes a call wait.

To have other users approve, a workspace owner or admin opens the project's **Settings** tab, then **Agent approvers**
in the environment's menu, and picks **Specific users and groups**.

They then approve every waiting call that uses a secret of that environment. The agent's own user can still deny a call,
but not approve it, even when they are on the list. When one call uses secrets of several environments, the user who
approves must be on the list of each; otherwise an owner or admin approves it.

This does not cover [MCP](../agent-gateway/mcp-servers.md) tool calls, which have approvers of their own.

## Approval policies

Approval policies need the Business or Enterprise plan. A policy replaces the single approval of one environment.

1. On **Access > Approvals**, open **Choose environments** and choose **Policy** beside an environment where approval is
   on.
2. Turn on **Use an approval policy**.
3. **Approvals:** set **Approvals needed** (up to 10) and **Who approves**. **Add step** adds another step, up to 5.
   Each step starts when the one before it is complete, and a user approves a change once.
4. **Rules:** choose who can approve their own change (workspace owners, any approver or nobody), how long a change
   waits (1 to 30 days), and whether to **Require a reason**.
5. **Emergency:** decide whether to **Allow emergency bypass**, and for whom.

One refusal ends a change, at any step.

An agent's call can take several approvals too: with Business or Enterprise, **Agent approvers** has **Approvals a call needs**.

### Emergency bypass

A user on the bypass list can make their own waiting change at once: **Bypass approval** in its menu, a reason, then
**Make the change**. The audit log records it as a bypass, and owners, admins and the approvers are told.

## After the plan ends

What was set keeps working, so leaving a plan removes no check. Waiting changes can still be answered, and an owner or
admin can turn approvals off or remove a policy.
