---
name: locksmith-held-calls
description: Handle a tool call that Locksmith held for a person's approval or refused. Use when a call answers approval_required, tool_denied, unknown_tool or skill_unknown.
---

# Handle a held or refused call

Some tools on a company's MCP servers need a person to approve each call. Locksmith never makes you wait on an open
call: it answers at once, and asks the person in the background.

## approval_required

The error's `reason` says where the request stands:

| Reason | What to do |
|---|---|
| `approval_pending` | A request for the call is open. Tell your user what you asked to run and why, and that it waits for their approval. Call the tool again with the same arguments once they say it is approved. Calling it again sooner joins the same request. |
| `approval_denied` | A person said no. Do not call it again unless they ask you to. Look for another way to finish the task, or tell your user it cannot be done. |
| `approval_unavailable` | Nobody can approve it right now, or too many of your calls are waiting. Tell your user; do not retry in a loop. |

If your client can open links, the first answer may be a link to the request instead. Show it to your user.

An approval covers one call with exactly the same arguments, or a tool for a while. Changed arguments need a new
approval.

## tool_denied

An access rule denies the tool to you. Do not retry. If the task needs it, follow the `locksmith-access` skill.

## unknown_tool or skill_unknown

The tool or skill does not exist for you: it may be hidden by a rule. Treat it like `tool_denied`.

## Questions from a server

A server may ask your user a question during a call (a form or a link). Locksmith passes it on and checks the answer.
Never put a secret, password or token in an answer: Locksmith refuses it.
