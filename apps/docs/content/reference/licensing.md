---
description: Which licence covers which part of Locksmith, and why a licence never stops you reaching your secrets.
nav: Licensing
---

# Licensing

| Part | Licence |
|---|---|
| The server: API, gateway and console (`services/`) | AGPL-3.0-only |
| Libraries, the `smith` CLI, connectors, SDKs and agent integrations (`crates/`, `packages/`, `integrations/`) | Apache-2.0 |
| Third-party components | Their own licences, listed in `THIRD_PARTY.md` |

Everything in the repository works without a licence key. Unlocking, reading, writing and exporting your secrets
never depends on a subscription, a bill or a licence check.

Paid features are not in the open repository. They are built separately and plug in at defined places in the open
code, which works with nothing plugged in.
