---
description: Where Locksmith uses post-quantum cryptography, always paired with a classical algorithm.
nav: Post-quantum cryptography
---

# Post-quantum cryptography

Data encrypted today could be stored and decrypted later by a quantum computer. Locksmith uses post-quantum
algorithms wherever a key protects secrets or proves who someone is, always **hybrid**: paired with a classical
algorithm, so an attacker has to break both.

| Where | Classical | Post-quantum | Together |
|---|---|---|---|
| TLS between every part | X25519 | ML-KEM-768 | `X25519MLKEM768`, offered first |
| Sealing secret values to an environment's key | X25519 | ML-KEM-768 | X-Wing |
| Signatures on environment keys | Ed25519 | ML-DSA-65 | both signatures, both checked |
| Signed checkpoints of the audit log | Ed25519 | ML-DSA-65 | both signatures, both checked |
| Agent tokens | Ed25519 | ML-DSA-44 | the IETF composite signature `ML-DSA-44-Ed25519` |
| Share links | X25519 | ML-KEM-768 | X-Wing |

The algorithms are the NIST standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204). X-Wing and the composite token
signature are IETF drafts that combine them with X25519 and Ed25519.

## Values sealed before the switch

Values sealed with the older classical-only key still open. The gateway re-seals them to the hybrid key in the
background, changing only the wrapped key, never the stored ciphertext of the value.

> [!NOTE]
> The post-quantum implementations used are not yet independently audited. Because every use is hybrid, the
> classical algorithm still protects you if one of them has a flaw.
