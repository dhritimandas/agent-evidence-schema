"""Canonical serialization, signing, and verification for evidence records."""

import hashlib
import json
from base64 import b64decode, b64encode

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SIGNATURE_ALG = "ed25519"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ED25519_MULTICODEC_PREFIX = b"\xed\x01"


class RecordParseError(ValueError):
    """Raised when record text breaks the strict parsing rules."""


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise RecordParseError(f"duplicate key: {key!r}")
        obj[key] = value
    return obj


def _reject_float(token: str) -> None:
    raise RecordParseError(f"non-integer number: {token}")


def _reject_constant(token: str) -> None:
    raise RecordParseError(f"non-finite number: {token}")


def _reject_floats(value: object) -> None:
    if isinstance(value, float):
        raise RecordParseError(f"non-integer number: {value!r}")
    if isinstance(value, dict):
        for item in value.values():
            _reject_floats(item)
    elif isinstance(value, list):
        for item in value:
            _reject_floats(item)


def parse_record(text: str | bytes) -> dict:
    """Parse record JSON text under the strict v0.2 rules.

    Any number token with a fraction or an exponent (for example `1.0` or `1e2`)
    is rejected, as are `NaN`, `Infinity`, and duplicate object keys.

    Args:
        text: The record as JSON text. Bytes must be UTF-8.

    Returns:
        The parsed record.

    Raises:
        RecordParseError: If the text breaks a strict parsing rule or is not an
            object.
        json.JSONDecodeError: If the text is not JSON.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    record = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )
    if not isinstance(record, dict):
        raise RecordParseError("a record must be a JSON object")
    return record


def canonical_bytes(record: dict) -> bytes:
    """Serialize a record with the JSON Canonicalization Scheme (RFC 8785).

    Args:
        record: The evidence record to serialize.

    Returns:
        The RFC 8785 canonical UTF-8 bytes of the record.

    Raises:
        RecordParseError: If the record contains a float.
    """
    _reject_floats(record)
    return rfc8785.dumps(record)


def sign_record(record: dict, private_key: Ed25519PrivateKey) -> dict:
    """Sign a record with an Ed25519 private key.

    Signs the RFC 8785 canonical bytes of every field except `signature`. Returns a new
    record with `signature_alg` and `signature` set; does not mutate the input.

    Args:
        record: The evidence record to sign. Must not already contain `signature`.
        private_key: The observer's Ed25519 private key.

    Returns:
        A copy of `record` with `signature_alg` and `signature` added.
    """
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    unsigned["signature_alg"] = SIGNATURE_ALG
    payload = canonical_bytes(unsigned)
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
    payload = canonical_bytes(unsigned)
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
        The sha256 digest of the record's canonical bytes, as `sha256:<hex>`.
    """
    digest = hashlib.sha256(canonical_bytes(record)).hexdigest()
    return f"sha256:{digest}"


def _base58btc(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeros + encoded


def did_key_from_public_key(public_key: Ed25519PublicKey) -> str:
    """Encode an Ed25519 public key as a did:key identifier.

    Args:
        public_key: The Ed25519 public key.

    Returns:
        `did:key:z` followed by the base58btc encoding of the ed25519-pub
        multicodec prefix and the 32 raw key bytes.
    """
    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return f"did:key:z{_base58btc(ED25519_MULTICODEC_PREFIX + raw)}"
