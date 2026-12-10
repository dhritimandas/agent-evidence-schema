"""Canonical serialization, signing, and verification for evidence records."""

import hashlib
import json
import unicodedata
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
    """Reject values that have more than one valid byte form: floats, non-NFC text."""
    if isinstance(value, float):
        raise RecordParseError(f"non-integer number: {value!r}")
    if isinstance(value, str) and not unicodedata.is_normalized("NFC", value):
        raise RecordParseError(f"string is not in Unicode NFC: {value!r}")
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
    _reject_floats(record)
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
        A malformed signature or a record that cannot be canonicalized is False,
        never an exception.
    """
    signature_field = record.get("signature")
    if not isinstance(signature_field, str) or not signature_field.startswith(
        "base64:"
    ):
        return False
    try:
        signature = b64decode(signature_field.removeprefix("base64:"), validate=True)
        unsigned = {k: v for k, v in record.items() if k != "signature"}
        payload = canonical_bytes(unsigned)
        public_key.verify(signature, payload)
    except (InvalidSignature, ValueError):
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


def _base58btc_decode(text: str) -> bytes:
    number = 0
    for char in text:
        index = BASE58_ALPHABET.find(char)
        if index < 0:
            raise ValueError(f"not a base58btc character: {char!r}")
        number = number * 58 + index
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading_ones = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_ones + body


def public_key_from_did_key(did: str) -> Ed25519PublicKey:
    """Decode an Ed25519 did:key identifier to its public key.

    Args:
        did: A `did:key:z...` identifier for an Ed25519 key.

    Returns:
        The public key.

    Raises:
        ValueError: If `did` is not an Ed25519 did:key.
    """
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("not a did:key identifier")
    raw = _base58btc_decode(did.removeprefix("did:key:z"))
    if len(raw) != 34 or not raw.startswith(ED25519_MULTICODEC_PREFIX):
        raise ValueError("not an Ed25519 did:key")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def check_record(record: dict) -> list[str]:
    """Check the rules a consumer can apply with the record alone.

    The checks are: the signature verifies under the key that
    `observer.key_id` names, and the observer is not the subject. Schema
    validation is separate (use the JSON Schema). This says nothing about
    whether the observer is admitted or honest; see SPEC, "What a record does
    not prove".

    Args:
        record: A parsed evidence record (see `parse_record`).

    Returns:
        A list of failures. An empty list means every check passed.
    """
    failures: list[str] = []
    observer = record.get("observer")
    subject = record.get("subject")
    observer = observer if isinstance(observer, dict) else {}
    subject = subject if isinstance(subject, dict) else {}
    try:
        key = public_key_from_did_key(observer.get("key_id"))
    except ValueError as error:
        failures.append(f"observer.key_id: {error}")
    else:
        if not verify_record(record, key):
            failures.append("signature does not verify under observer.key_id")
    identities = {observer.get("id"), observer.get("key_id")} - {None}
    if subject.get("id") in identities:
        failures.append(
            "the observer is the subject: a subject cannot sign its own record"
        )
    return failures


def check_outcome_report(report: dict, witness: dict) -> list[str]:
    """Check that an outcome report is tied to a witnessed interaction.

    An `outcome_report` is the caller's judgement of a result. It counts as
    interaction-bound only if an independent observer that relayed the call
    signed an `interaction_witness` record for the same interaction, and the
    report names that record by hash.

    Args:
        report: A parsed `outcome_report` record.
        witness: The parsed `interaction_witness` record the report names.

    Returns:
        A list of failures. An empty list means the report is bound to the
        witness. It does not mean the report is true.
    """
    failures = [f"report: {failure}" for failure in check_record(report)]
    failures += [f"witness: {failure}" for failure in check_record(witness)]
    section = lambda record, name: (
        record.get(name) if isinstance(record.get(name), dict) else {}
    )
    if report.get("type") != "outcome_report":
        failures.append("report: type is not outcome_report")
    if witness.get("type") != "interaction_witness":
        failures.append("witness: type is not interaction_witness")
    if section(report, "interaction").get("witness") != chain_hash(witness):
        failures.append(
            "report.interaction.witness is not the hash of the witness record"
        )
    if section(report, "interaction").get("ref") != section(witness, "interaction").get(
        "ref"
    ):
        failures.append("the two records name different interactions")
    if section(report, "subject").get("id") != section(witness, "subject").get("id"):
        failures.append("the two records name different subjects")
    report_observer = section(report, "observer")
    witness_observer = section(witness, "observer")
    if report_observer.get("key_id") == witness_observer.get("key_id"):
        failures.append("the reporter is its own witness")
    return failures


def _main(argv: list[str]) -> int:
    """Check record files, or check a report against its witness."""
    if len(argv) == 3 and argv[0] == "bind":
        try:
            with open(argv[1], "rb") as report, open(argv[2], "rb") as witness:
                failures = check_outcome_report(
                    parse_record(report.read()), parse_record(witness.read())
                )
        except (OSError, ValueError) as error:
            failures = [str(error)]
        print("OK   report is bound to the witness" if not failures else "FAIL")
        for failure in failures:
            print(f"  - {failure}")
        return 1 if failures else 0
    if len(argv) < 2 or argv[0] != "verify":
        print("usage: python evidence_record.py verify <record.json>...")
        print(
            "       python evidence_record.py bind <outcome_report.json> <witness.json>"
        )
        return 2
    status = 0
    for path in argv[1:]:
        try:
            with open(path, "rb") as handle:
                failures = check_record(parse_record(handle.read()))
        except (OSError, ValueError) as error:
            failures = [str(error)]
        if failures:
            status = 1
            print(f"FAIL {path}")
            for failure in failures:
                print(f"  - {failure}")
        else:
            print(f"OK   {path}")
    return status


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
