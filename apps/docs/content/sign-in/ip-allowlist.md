---
description: Let a workspace open only from the network addresses you list, such as your office or VPN.
nav: IP allowlist
plans: [team, business, enterprise]
since: 0.2.0
---

# IP allowlist

With an IP allowlist a workspace opens only from the network addresses you list, such as your office or your VPN. A
user who signs in from anywhere else sees which address they came from and what to do about it, and nothing of the
workspace.

## What it covers

| Covered | Not covered |
|---|---|
| Users in the console | Agents. Each access key has an IP allow-list of its own, set when you add the agent |
| The API, with a user's sign-in or API key | API keys of service accounts. Each key has allowed addresses of its own |
| The command line, signed in as a user | Agent requests through the gateway |
| AI apps a user authorized on the workspace | SCIM provisioning, which uses its own token |
| | Share links, which open for anyone who has one |

A user who is in several workspaces can still open the others.

## Turn it on

1. Open **Administration > Settings > Authentication** and choose **Set up** next to **IP allowlist**.
2. Add your addresses. An entry is one address (`203.0.113.7`) or a range (`203.0.113.0/24`), IPv4 or IPv6, with a
   note that says whose it is. **Add my address** adds the one you are on.
3. Turn on **Only allow these addresses** and save. It applies at once, to everyone who is signed in already too.

Locksmith refuses to save a list that leaves out the address you are on, so a typing mistake does not lock you out.

- A list holds up to 100 entries. The widest range is `/8` for IPv4 and `/16` for IPv6.
- Many networks have both an IPv4 and an IPv6 address, and a browser may use either. Add both.
- Owners and admins change the list. Only an owner turns it off.
- If the plan ends, a list that is on stays on. Removing an entry and turning the list off work on every plan.

The audit log has every change, with the addresses added and removed, and the visits that were refused.

## Lost access

If your address changed and nobody can open the workspace, on Locksmith Cloud contact support. On a self-hosted
install, `locksmith sign-in-rules reset` on the server turns every IP allowlist off and keeps its entries. It also
resets the workspaces' [authentication rules](two-factor-authentication.md#require-it-for-a-workspace) and turns 2FA
off for every user.

## Self-hosted installs

The server has to see where each user comes from:

- Behind a [reverse proxy](../self-hosting/reverse-proxy.md), it takes the right-most `X-Forwarded-For` entry. If you
  have two proxies in a row, or yours writes the address in another header, name that header in
  [`LOCKSMITH_CLIENT_IP_HEADER`](../self-hosting/settings.md).
- Make sure the server's own port can be reached only through the proxy. Anyone inside the network who reaches it
  directly can write these headers themselves.
- If the settings page shows an address that is not yours, such as `172.18.0.1`, the proxy does not pass the address
  on. Fix that first: every user would look the same to the list.
