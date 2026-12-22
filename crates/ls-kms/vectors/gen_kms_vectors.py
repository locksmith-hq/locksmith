#!/usr/bin/env python3
"""Independent generator for the ls-kms known-answer vectors (kms-v1.json).

Builds every key and token with pyca/cryptography and hashlib, not the Rust crates under test:
public keys from each spec's 32-byte seed, HMAC-SHA256 tags, Ed25519 and ML-DSA signatures,
AES-256-GCM tokens (fixed nonces, so exact bytes) and X-Wing HPKE tokens (open vectors: pyca's
ML-KEM encapsulation is randomized, so the Rust test opens them). X-Wing and the RFC 9180 key
schedule come from ls-envelope's generator, which checks them against the draft's own vectors.

Run from the repository root, only when the format changes:

    python3 crates/ls-kms/vectors/gen_kms_vectors.py \\
        ~/.cargo/registry/src/*/x-wing-0.1.1/tests/test-vectors.json \\
        > crates/ls-kms/vectors/kms-v1.json

All keys, ids and messages here are fixed test data, not secrets.
"""
import hashlib
import hmac
import importlib.util
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "xwing", os.path.join(HERE, "..", "..", "ls-envelope", "vectors", "gen_xwing_hpke_vectors.py"))
xw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(xw)

LABEL = b"locksmith-kms-v1"
ECDSA_INFO = b"locksmith.kms.ecdsa-p256.v1"
RSA_INFO = b"locksmith.kms.rsa-3072.v1"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
HYBRID_INFO = b"locksmith.kms.ed25519+ml-dsa-65.v1"
ALG = {"aes-256-gcm": 1, "hmac-sha-256": 2, "x-wing": 3, "ml-dsa-65": 4, "ml-dsa-87": 5,
       "ed25519+ml-dsa-65": 6, "ed25519": 7, "ecdsa-p256": 8, "rsa-3072": 9}
KIND = {"ciphertext": 1, "signature": 2, "mac": 3}


def field(b):
    return struct.pack(">H", len(b)) + b


def header(kind, spec, version, key_id):
    return b"LK" + bytes([1, KIND[kind], ALG[spec]]) + struct.pack(">I", version) + key_id


def raw(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def ed(seed):
    return Ed25519PrivateKey.from_private_bytes(seed)


def hkdf(seed, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(seed)


def hybrid_ml_seed(seed):
    return hkdf(seed, HYBRID_INFO)


def ecdsa_key(seed):
    for n in range(16):
        d = int.from_bytes(hkdf(seed, ECDSA_INFO + b"." + str(n).encode()), "big")
        if 0 < d < P256_N:
            return ec.derive_private_key(d, ec.SECP256R1())
    raise ValueError("no scalar")


_rsa = {}


def rsa_key(seed):
    """RSA keys are random, not made from the seed: one per seed and run."""
    return _rsa.setdefault(seed, rsa.generate_private_key(public_exponent=65537, key_size=3072))


def rsa_sealed(seed, nonce):
    der = rsa_key(seed).private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    return nonce + AESGCM(hkdf(seed, RSA_INFO)).encrypt(nonce, der, field(RSA_INFO))


def spki(key):
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def public_key(spec, seed):
    if spec == "x-wing":
        return xw.public_key(seed)
    if spec == "ml-dsa-65":
        return MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    if spec == "ml-dsa-87":
        return MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    if spec == "ed25519":
        return raw(ed(seed).public_key())
    if spec == "ed25519+ml-dsa-65":
        ml = MLDSA65PrivateKey.from_seed_bytes(hybrid_ml_seed(seed))
        return raw(ed(seed).public_key()) + ml.public_key().public_bytes_raw()
    if spec == "ecdsa-p256":
        return spki(ecdsa_key(seed))
    if spec == "rsa-3072":
        return spki(rsa_key(seed))
    return None


def sign(spec, seed, msg):
    if spec == "ml-dsa-65":
        return MLDSA65PrivateKey.from_seed_bytes(seed).sign(msg)
    if spec == "ml-dsa-87":
        return MLDSA87PrivateKey.from_seed_bytes(seed).sign(msg)
    if spec == "ed25519":
        return ed(seed).sign(msg)
    if spec == "ed25519+ml-dsa-65":
        return ed(seed).sign(msg) + MLDSA65PrivateKey.from_seed_bytes(hybrid_ml_seed(seed)).sign(msg)
    if spec == "ecdsa-p256":
        der = ecdsa_key(seed).sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return b"".join(n.to_bytes(32, "big") for n in decode_dss_signature(der))
    if spec == "rsa-3072":
        return rsa_key(seed).sign(msg, padding.PKCS1v15(), hashes.SHA256())
    raise ValueError(spec)


def xwing_token(seed, version, key_id, context, plaintext):
    hdr = header("ciphertext", "x-wing", version, key_id)
    shared, enc = xw.encapsulate(xw.public_key(seed))
    key, nonce = xw.key_schedule_base(shared, field(LABEL) + field(hdr))
    return hdr + enc + AESGCM(key).encrypt(nonce, plaintext, context)


def aes_token(seed, version, key_id, context, plaintext, nonce):
    hdr = header("ciphertext", "aes-256-gcm", version, key_id)
    aad = field(LABEL) + field(hdr) + field(context)
    return hdr + nonce + AESGCM(seed).encrypt(nonce, plaintext, aad)


CASES = [
    dict(seed=bytes(range(32)), version=1, key_id=b"\x11" * 16, context=b"",
         message=b"", nonce=b"\x00" * 12),
    dict(seed=b"\x42" * 32, version=7, key_id=bytes(range(16)), context=b"tenant=acme",
         message=b"release v1.2.3", nonce=bytes(range(12))),
    dict(seed=bytes(range(255, 223, -1)), version=0xFFFFFFFF, key_id=b"\xff" * 16,
         context=b"\x00\x01binary\xff", message=bytes(range(256)), nonce=b"\xff" * 12),
]


def main():
    if len(sys.argv) != 2 or not os.path.exists(sys.argv[1]):
        sys.exit("usage: gen_kms_vectors.py <x-wing test-vectors.json>")
    xw.check_draft_vectors(sys.argv[1])
    out = []
    for c in CASES:
        seed, v, kid = c["seed"], c["version"], c["key_id"]
        for spec in ALG:
            e = {"spec": spec, "seed": seed.hex(), "version": v, "kid": kid.hex(),
                 "context": c["context"].hex(), "message": c["message"].hex()}
            pk = public_key(spec, seed)
            if pk is not None:
                e["pk"] = pk.hex()
            if spec == "rsa-3072":
                e["sealed"] = rsa_sealed(seed, c["nonce"]).hex()
            if spec == "aes-256-gcm":
                e["out"] = aes_token(seed, v, kid, c["context"], c["message"], c["nonce"]).hex()
            elif spec == "x-wing":
                e["out"] = xwing_token(seed, v, kid, c["context"], c["message"]).hex()
            elif spec == "hmac-sha-256":
                tag = hmac.new(seed, c["message"], hashlib.sha256).digest()
                e["out"] = (header("mac", spec, v, kid) + tag).hex()
            else:
                e["out"] = (header("signature", spec, v, kid) + sign(spec, seed, c["message"])).hex()
            out.append(e)
    print(json.dumps({
        "format": "ls-kms v1 tokens: 25-byte header 'LK' | 1 | kind | alg | version u32 BE | key id",
        "generator": "vectors/gen_kms_vectors.py (pyca/cryptography and hashlib)",
        "vectors": out,
    }, indent=2))


if __name__ == "__main__":
    main()
