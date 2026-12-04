---
name: locksmith-gateway-blocked
description: Use immediately when a Locksmith gateway call is refused, denied, revoked, paused, expired or not authenticated, or when a needed secret is not in list_my_keys.
---

# When the gateway refuses

1. Stop. Do not retry the same call, rephrase it, or reach the secret another way (another secret, another host, a local file, an environment variable, a different tool).
2. Call `explain_block` with the exact error code you got (for example `no_grant`, `denied`, `not_found`, `agents_paused`, `unauthenticated`).
3. Tell the person in plain words what you were doing, what refused it, and what they can change in the Locksmith console. Then wait.

What the common codes mean:

- `no_grant`: this agent may not use that secret. The person can grant it under Agent Gateway, or the secret is outside their own project role.
- `denied`: the secret may not go to that host. Each secret is bound to one API origin.
- `agents_paused` or `unauthenticated` after it worked before: a person paused agents or revoked this session on purpose. Do nothing further with Locksmith until told.
- `not_found`: the secret or that version does not exist. Call `list_my_keys` again and use what it shows.
