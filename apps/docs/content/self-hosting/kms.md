---
description: Create encryption and signing keys that agents use through the gateway and never hold.
nav: Keys (KMS)
plans: [free, team, enterprise]
runs: [self-hosted]
---

# Keys (KMS)

Locksmith keeps encryption, MAC and signing keys that agents and apps use without ever holding them. The server makes
each key and keeps it only wrapped by the install's key in the `data` volume; the gateway unwraps it for one operation
and drops it. Every key is quantum-safe by default. Nothing needs to be set up on a self-hosted install beyond the
gateway it already runs.

## Create a key

Open **KMS** in the product menu and choose **Create a key**. Pick the project, the **Key type** and, if you like, a
**Rotation** schedule.

| Key type | Operations |
|---|---|
| `aes-256-gcm` (default) | `encrypt`, `decrypt`, `generate_data_key`, `re_encrypt` |
| `x-wing` (ML-KEM-768 + X25519) | the same, and anyone can encrypt offline with its public key |
| `hmac-sha-256` | `generate_mac`, `verify_mac` |
| `ed25519+ml-dsa-65` | `sign`, `verify` (both signatures must hold) |
| `ml-dsa-65`, `ml-dsa-87` | `sign`, `verify` |
| `ed25519` | `sign`, `verify`, for verifiers that cannot read post-quantum signatures |
| `ecdsa-p256` | `sign`, `verify`: ECDSA with SHA-256, for verifiers that take only ECDSA (`ES256`) |
| `rsa-3072` | `sign`, `verify`: PKCS #1 v1.5 with SHA-256, for verifiers that take only RSA (`RS256`) |

Prefer a post-quantum key type when you control both sides: a large quantum computer would break the last three.

Workspace owners and admins and the project's admins create, rotate, turn off and delete keys and give them to agents.
Everyone who sees the project sees its keys and can check a signature.

## Give an agent a key

Open the key, then under **Agents that may use it** choose **Add an agent**. Pick the agent, the operations it may run
(for example `encrypt` only) and, if you like, an end date. An agent without a grant, or asking for an operation its
grant leaves out, is refused, and the refusal is in the key's **Activity**.

## Use a key from an agent

An agent signed in with `smith login --agent` uses a key with `smith kms <operation> <key>`, where the key is its id
as the console shows it (`kms_…`). smith prints the gateway's answer as JSON.

```sh
printf 'invoice 42' | smith kms encrypt kms_8f2kq0x7m3wd --context "$(printf 'tenant=acme' | base64)"
# {"ciphertext":"...","key_version":1}
smith kms decrypt kms_8f2kq0x7m3wd --ciphertext "$CIPHERTEXT" --context "$(printf 'tenant=acme' | base64)"
# {"plaintext":"aW52b2ljZSA0Mg==","key_version":1}
printf 'release v1.4.0' | smith kms sign kms_3jd81mzq0b4x
```

- `encrypt` reads the plaintext on stdin. `sign`, `verify`, `generate_mac` and `verify_mac` read the message on stdin
  unless you give `--message`.
- The other inputs are flags, in base64: `--ciphertext`, `--context`, `--new-context` (for `re_encrypt`),
  `--message`, `--signature`, `--mac`.

Without smith, call the gateway with the agent token (the one `smith login --agent` keeps, or an MCP sign-in gives it).
Inputs and outputs are base64.

```sh
curl -s "$LOCKSMITH_GATEWAY_URL/v1/kms/keys/kms_8f2kq0x7m3wd/encrypt" \
  -H "Authorization: Bearer $AGENT_TOKEN" -H "Content-Type: application/json" \
  -d "{\"plaintext\": \"$(printf 'hello' | base64)\"}"
# {"ciphertext":"...","key_version":1}
```

| Operation | Request fields | Answer |
|---|---|---|
| `encrypt` | `plaintext`, optional `context` | `ciphertext`, `key_version` |
| `decrypt` | `ciphertext`, optional `context` (the same as at encrypt) | `plaintext`, `key_version` |
| `generate_data_key` | optional `context` | `plaintext` (a new data key), `ciphertext` (the same key encrypted), `key_version` |
| `re_encrypt` | `ciphertext`, optional `context` and `new_context` | `ciphertext` under the current version |
| `sign` / `verify` | `message` (and `signature` to verify) | `signature` / `valid` |
| `generate_mac` / `verify_mac` | `message` (and `mac` to verify) | `mac` / `valid` |

### Check a signature somewhere else

A signature starts with 25 bytes that name the key and its version. The rest is the plain signature, which any library
checks with the public key of that version (`public-key` in the API below): for `ecdsa-p256` it is `r` then `s`, 32 bytes
each, as a JWT with `ES256` carries it, and for `rsa-3072` the PKCS #1 v1.5 signature, as `RS256` carries it. Those two
public keys are in DER (SubjectPublicKeyInfo), the others are the raw key.

A ciphertext, signature or MAC names the key version that made it, so a key rotates without breaking what it made.
`decrypt` and `generate_data_key` return plaintext to the agent: give them only to agents that need the data back.

> [!SELF-HOSTED]
> Up to 0.1.0-beta.7, the gateway takes only the key's internal id, which the console doesn't show, and smith has no
> `kms` command. Both work from 0.1.0.

## Rotate, retire and delete

- **Rotate** gives the key a new version now; a **Rotation schedule** does it every so many days. Old versions keep
  decrypting and verifying.
- **Retire** versions by raising the oldest version still accepted.
- Turn a key off to stop every use at once, and on again to resume.
- **Deletion** waits 7 to 30 days; until then you can take it back. After that the key can never be used again.

Every use and every change is in the [audit log](../agent-gateway/audit-log.md), with the key, the operation and the
outcome, never the data.

## Through the API

People and CI manage keys at the server (`/v1/kms/keys`, `/v1/projects/{project_id}/kms/keys`, and per key `rotate`,
`deletion`, `versions`, `public-key`, `verify` and `grants`). The full list is in `services/control-plane/openapi.json`
of the repository.
