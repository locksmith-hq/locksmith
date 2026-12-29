---
name: locksmith-access
description: Ask for access to a secret or a tool you are not allowed to use yet. Use when Locksmith answers no_grant, tool_denied or unknown_tool, or when a task needs a secret that list_my_keys does not show.
---

# Ask for access through Locksmith

People decide what you may use. You can ask, and you cannot grant yourself anything. Do not try another route to the same
secret or tool (a copy of the secret, another server, a different agent).

## A secret, or a whole environment

1. Check `list_my_keys`: you may have it under another name.
2. Know what it is called. Take the name, the project and the environment from the task or from your user. If you do not
   know them, ask your user. Do not guess names: a wrong one and one you may not hear of get the same answer.
3. Call `request_access` with `key_names`, `project` and `environment`, or with the ids alone (`sec_...`). Leave
   `key_names` out only when the task needs the whole environment. Give the shortest `minutes` that is enough, and a
   `reason` that says what you will do with it, in a sentence or two. A person reads it.
4. Tell your user what you asked for and why, and give them the `approval_url` if there is one. They approve it, or send
   it to someone who can.
5. Go on with work that does not need it. Call `check_approval` with the `request_id` as `approval_id` and a
   `wait_seconds` of up to 50 when you have nothing else to do.

| Answer of `check_approval` | What to do |
|---|---|
| `waiting` | Nobody has decided. Go on with other work and check again later. |
| `approved` | You have it, and only you, until it ends: `list_my_keys` shows when. |
| `denied` | A person said no. Do not ask again. Ask your user what to do instead. |
| `expired` | It ended, was taken back, or nobody answered. Ask again only if the task still needs it. |

If you do not have the `request_access` tool, tell your user the secret's name, the host you need it for and why. A
project admin, a workspace owner or an admin can give it.

## An MCP server

Call `request_access` with `mcp_server` (its name), `tools` and a `reason`, in place of keys. Ask for `queries` unless the
task changes something: `queries_and_mutations` adds tools that change things, `everything` adds tools that delete. The
answer is the same whether or not your workspace has such a server, so take the name from the task or from your user.
Then tell your user and wait as for a secret. After a yes, `check_approval` says where the server is on this gateway.

## One tool of an MCP server you already use

A tool you cannot see on a server is hidden from you. If the server has tools of that kind that you do not see, ask for
the server again with the next level of `tools`. For a refusal, call `explain_block` with its code or message. Tell
your user the server and the tool's name, and what you want to do with it. Access rules for a server's tools are under
Smith MCP in the Locksmith console. Try again only once your user says access was given.

## Do not

- Do not ask anyone to paste a secret into the conversation, a file or an environment variable.
- Do not ask for more than the task needs, or for the same thing again after a no.
- Do not call the same refused tool again and again: the answer will not change until a person changes it.
