---
name: locksmith-gateway-blocked
description: Use immediately when a Locksmith gateway call is refused, denied, revoked, paused, expired or not authenticated, or when a needed secret is not in list_my_keys.
---

# When the gateway refuses

1. Stop. Unless the code is `approval_required` and the call still waits, or `no_grant` and you can ask (below), do not retry the same call, rephrase it, or reach the secret another way (another secret, another host, a local file, an environment variable, a different tool).
2. Call `explain_block` with the exact error code you got (for example `no_grant`, `denied`, `not_found`, `agents_paused`, `unauthenticated`).
3. Tell the person in plain words what you were doing, what refused it, and what they can change in the Locksmith console. Then wait.

What the common codes mean:

- `no_grant`: this agent may not use that secret. If you know its name, project and environment and have the `request_access` tool, ask for it there with the reason, tell the person, and go on with work that does not need it; `check_approval` says when they decided. Otherwise tell the person which secret you need and why.
- `denied`: the secret may not go to that host. Each secret is bound to one API origin; the error's message names it. An owner or admin can bind it to another host on the Bindings page.
- `approval_required` with an `approval_id`: a person must approve this call first. Give them the `approval_url` if there is one, and call `check_approval` with the `approval_id`. Once it says `approved`, send exactly the same call again.
- `approval_required` from one of the company's other MCP servers has no `approval_id`, and `check_approval` does not know it. Follow its `reason` and `detail`: `approval_pending` waits for a person, so tell yours and call the tool again only once they say it is approved; `approval_denied` and `approval_unavailable` are final, so do not retry.
- `approval_denied`: a person said no to this call. Do not retry it.
- `agents_paused` or `unauthenticated` after it worked before: a person paused agents or revoked this session on purpose. Do nothing further with Locksmith until told.
- `agent_blocked`: an admin blocked this agent for now. It works again when the block ends; no need to sign in again.
- `member_removed`: the person who connected this agent is no longer a member of the workspace. Its keys are gone with them.
- `account_suspended`: the account of the person who connected this agent is suspended. Stop; signing in again does not help. They can contact Locksmith support.
- `workspace_deleted`: the workspace was deleted. Stop; signing in again does not help. It works again only if an owner restores the workspace.
- `not_found`: the secret or that version does not exist. Call `list_my_keys` again and use what it shows.
