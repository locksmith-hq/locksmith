# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

(The console is a web app; the docs and the landing page are static sites. The desktop app is paused.)

## Users

- Developers who run AI coding agents (Claude Code, Cursor, Codex and others). They store secrets per project and
  environment, connect their agents, and check what the agents did.
- Workspace owners and security or platform leads. They decide who and which agents may use a secret, review activity and
  revoke access.

## Product Purpose

Locksmith is an open-source secrets platform and credential gateway for AI coding agents: agents perform authenticated
operations without ever holding the credential. Success is an agent that gets its work done while no secret reaches its
context, files, shell history or transcript, and a human who can see and stop anything at once.

## Positioning

Agents act, they never hold. The agent asks, and Locksmith signs, relays or injects the credential for it. Every
protection is labelled honestly as prevention, containment or detection.

## Operating Context

- The console manages workspaces, projects, environments, secrets, grants, agent sessions, keys and the audit log.
- The gateway makes the calls an agent was granted. It is the one place a sealed value is opened.
- `smith` is the command line, and `locksmithd` the local daemon.
- It runs self-hosted from one Docker Compose file or a Helm chart. The hosted service is not open yet.

## Capabilities and Constraints

- Values are sealed in the browser or on the user's machine before they are sent. The API and the database hold ciphertext
  only.
- Unlock, export and read never depend on a plan, a bill or a licence check. Writing doesn't either on your own server; in
  Locksmith Cloud, an unpaid renewal stops it until you pay.
- Every web UI is built from the design system (`design-system/`). The rules are in [AGENTS.md](AGENTS.md#ui-rules).

## Brand Commitments

- Name: Locksmith. CLI: `smith`.
- Feel: technical and clean; it must read as a trustworthy security company.
- The mark is built around a lock, but no generic padlock or shield clip-art.

## Evidence on Hand

- No customers, testimonials or benchmarks exist yet. Do not invent them.

## Product Principles

1. Show what happened, not what might: every screen answers "what can agents do right now, and what did they do".
2. Stopping is always one action away: block and revoke are never buried.
3. Names, never values: lists, activity and logs carry key names and events, never a secret value.
4. Honest labels: prevention, containment and detection are named as such.

## Accessibility & Inclusion

- Keyboard-operable throughout; visible focus; status changes announced (`aria-live`).
