# Locksmith KMS

Keys that agents and services **use** but never **hold**: encrypt, decrypt, sign and MAC
through the Locksmith gateway, with every key quantum-safe by default.

## The idea in one picture

```
  person / CI                 control plane                    gateway                    agent
  ───────────                 ─────────────                    ───────                    ─────
  create key  ─────────────▶  makes a seed, wraps it with
                              the key service, stores only
                              the wrapped seed + public key
  grant agent ─────────────▶  kms_key_grants: which agent,
  (operations, expiry)        which operations, until when
                                                                              POST /v1/kms/keys/{id}/sign
                                                              ◀──────────────────────────────────────
                              material: state, the agent's
                              operations, wrapped versions ─▶ unwraps the seeds with its
                                                              own key credential, signs in
                                                              memory, drops the seeds
                              kms.used appended (fail closed) ◀ records the use
                                                              ─────────────────────────────────────▶
                                                                                         signature
```

The control plane only **wraps**; the gateway is the only place a version is **unwrapped**,
exactly like secret data keys. An agent receives results, never key bytes. There is no export.

`decrypt` and `generate_data_key` do hand the agent a plaintext: the data it encrypted itself, or
a fresh data key for envelope encryption. That is the point of those operations, and it is the
one place the rule "agents never receive secret values" bends: the agent gets back only what it
or its project sealed, never a Locksmith secret and never a key's own bytes. A grant decides
whether an agent may call them at all, so a key can be encrypt-only for one agent and
decrypt-only for another. Every copy of a plaintext inside the gateway is wiped when it is
dropped.

An operation unwraps only the versions it needs: the primary to seal, sign or MAC, the version a
token names to open or verify, both to re-encrypt. The control plane sends only those, so the
cost of a call never grows with a key's history.

## Key types

| Spec | Operations | Quantum safety |
|---|---|---|
| `aes-256-gcm` (default) | encrypt, decrypt, generate_data_key, re_encrypt | 256-bit symmetric |
| `x-wing` | the same, plus encrypt with the public key alone, offline | hybrid ML-KEM-768 + X25519 |
| `hmac-sha-256` | generate_mac, verify_mac | 256-bit symmetric |
| `ed25519+ml-dsa-65` | sign, verify (both signatures must hold) | hybrid |
| `ml-dsa-65`, `ml-dsa-87` | sign, verify (FIPS 204) | post-quantum |
| `ed25519` | sign, verify | classical, for verifiers that need it |
| `ecdsa-p256` | sign, verify: ECDSA with SHA-256, `r` then `s` (JOSE `ES256`) | classical, the same |
| `rsa-3072` | sign, verify: PKCS #1 v1.5 with SHA-256 (JOSE `RS256`) | classical, the same |

A version of any spec is one 32-byte seed. An RSA key is not made from a seed, so its private key is
stored next to the wrapped seed, encrypted under it: opening it still takes the gateway's unwrap.

Tokens (ciphertexts, signatures, MACs) start with a 25-byte header naming the key, the version
and the spec, so a key rotates without breaking what it made. Formats and independent test
vectors are in `src/wire.rs` and `tests/`.

## Lifecycle

- **Rotate** on demand or on a schedule (`rotation_days`); a due rotation happens on the next
  read, so no job is needed. Old versions keep decrypting and verifying. A new key made without
  `rotation_days` takes the workspace's default rotation (90 days unless changed; `0` asks for
  manual only).
- **Retire** old versions by raising `min_version` (only up).
- **Disable** to stop every use at once; **enable** to resume.
- **Schedule deletion** 7 to 30 days out (the workspace's default wait, 30 unless changed); cancel
  any time before.
- **Defaults**: `GET|PUT /v1/kms/defaults` hold the workspace's default rotation and deletion
  wait; workspace owners and admins change them (KMS > Settings in the console).
- **Public key** and **verify** need only the public key, so anyone with read access to the
  project can check a signature without a grant.

## API

Control plane (people, CI): `POST /v1/kms/keys`, `GET /v1/projects/{id}/kms/keys`,
`GET|PATCH /v1/kms/keys/{id}`, `POST .../rotate`, `POST|DELETE .../deletion`,
`GET .../versions`, `GET .../public-key`, `POST .../verify`, `GET|POST .../grants`,
`PATCH|DELETE .../grants/{grant_id}`. See `services/control-plane/openapi.json`.

Gateway (agents): `POST /v1/kms/keys/{key_id}/{operation}` with base64 fields
(`plaintext`, `ciphertext`, `context`, `new_context`, `message`, `signature`, `mac`).
Answers are `Cache-Control: no-store`.

## Guarantees

- Seeds live only in zeroizing types, never in logs, errors or responses.
- A grant is per agent, per key, per operation, with an optional expiry.
- Every use, allowed or refused, is a `kms.used` ledger event (key, operation, version,
  outcome, reason; never data). A result is withheld when its use is not recorded.
- Keys count against the plan's `kms_keys` limit; that limit never blocks decrypting or
  verifying what an existing key made.
- A plan can also cap `kms_operations_per_month`. Each use that went through counts once in
  `kms_usage` for its UTC month; refusals do not count. Once the count reaches the cap, the
  control plane places the workspace hold `kms.ops`, which stops `kms_ops`. While any live hold
  stops `kms_ops` (this one, or one an admin or a security quarantine places), the control plane
  sends the gateway no versions and every operation is refused with `operations_limit` (HTTP 429).
  The control plane lifts `kms.ops` itself once the month's count is under the cap again (the next
  month, or a plan with a higher cap or none). Keys and data are kept.
