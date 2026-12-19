---
name: locksmith-access
description: Get access to a secret or a tool you are not allowed to use yet. Use when Locksmith answers no_grant, tool_denied or unknown_tool, or when a task needs a secret that list_my_keys does not show.
---

# Ask for access through Locksmith

People decide what you may use. You cannot grant yourself access, and you must not try another route to the same
secret or tool (a copy of the secret, another server, a different agent).

## Steps

1. Find out what is missing. Call `list_my_keys` for secrets; a tool you cannot see on a server is hidden from you.
   For a refusal, call `explain_block` with its code or message: it names the rule, when there is one, and the next
   step.
2. Tell your user, in one short message, exactly what you need and why:
   - a secret: its name, the host you need it for, and whether you only read or also change data;
   - a tool: the server and the tool's name, and what you want to do with it.
3. Say who can give it. An owner, an admin or the project's manager gives access to secrets on the Grants page of the
   Locksmith console. Access rules for a server's tools are under Smith MCP. Your user may be one of them.
4. Stop the part of the task that needs it, and carry on with anything that does not. Try again only once your user
   says access was given.

## Do not

- Do not ask anyone to paste a secret into the conversation, a file or an environment variable.
- Do not call the same refused tool again and again: the answer will not change until a person changes a rule.
