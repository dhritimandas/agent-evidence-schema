"""Canonical serialization, signing, and verification for evidence records."""

import hashlib
import json
from base64 import b64decode, b64encode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SIGNATURE_ALG = "ed25519"


def canonical_json(record: dict) -> str:
    """Serialize a record deterministically: sorted keys, no whitespace.

    Args:
        record: The evidence record to serialize.

    Returns:
        A JSON string with sorted keys and no insignificant whitespace.
    """
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_record(record: dict, private_key: Ed25519PrivateKey) -> dict:
    """Sign a record with an Ed25519 private key.

    Signs the canonical JSON of every field except `signature`. Returns a new
    record with `signature_alg` and `signature` set; does not mutate the input.

    Args:
        record: The evidence record to sign. Must not already contain `signature`.
        private_key: The observer's Ed25519 private key.

    Returns:
        A copy of `record` with `signature_alg` and `signature` added.
    """
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    unsigned["signature_alg"] = SIGNATURE_ALG
    payload = canonical_json(unsigned).encode("utf-8")
    signature = private_key.sign(payload)
    return {**unsigned, "signature": f"base64:{b64encode(signature).decode('ascii')}"}


def verify_record(record: dict, public_key: Ed25519PublicKey) -> bool:
    """Verify a record's signature against an Ed25519 public key.

    Args:
        record: The evidence record to verify. Must contain `signature`.
        public_key: The observer's Ed25519 public key.

    Returns:
        True if the signature is valid for the record's other fields, False otherwise.
    """
    signature_field = record.get("signature", "")
    if not signature_field.startswith("base64:"):
        return False
    signature = b64decode(signature_field.removeprefix("base64:"))
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    payload = canonical_json(unsigned).encode("utf-8")
    try:
        public_key.verify(signature, payload)
    except InvalidSignature:
        return False
    return True


def chain_hash(record: dict) -> str:
    """Compute the hash-chain link for a record.

    Args:
        record: The evidence record to hash.

    Returns:
        The sha256 digest of the record's canonical JSON, as `sha256:<hex>`.
    """
    digest = hashlib.sha256(canonical_json(record).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"
