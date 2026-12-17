"""Canonical serialization, signing, and verification for evidence records."""

import hashlib
import json
import re
import unicodedata
from base64 import b64decode, b64encode
from collections.abc import Iterable
from datetime import datetime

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
MAX_SAFE_INTEGER = 2**53 - 1
TIMESTAMP = re.compile(
    r"[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{3})?Z"
)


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


MAX_DEPTH = 64


def _reject_floats(value: object, depth: int = 1) -> None:
    """Reject values that have more than one valid byte form: floats, non-NFC text.

    Also rejects nesting deeper than MAX_DEPTH objects or arrays.
    """
    if isinstance(value, (dict, list)) and depth > MAX_DEPTH:
        raise RecordParseError(f"nesting deeper than {MAX_DEPTH}")
    if isinstance(value, float):
        raise RecordParseError(f"non-integer number: {value!r}")
    if isinstance(value, bool):
        return
    if isinstance(value, int) and abs(value) > MAX_SAFE_INTEGER:
        raise RecordParseError(f"integer outside +/-(2^53 - 1): {value}")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise RecordParseError(f"string has a lone surrogate: {value!r}") from error
        if not unicodedata.is_normalized("NFC", value):
            raise RecordParseError(f"string is not in Unicode NFC: {value!r}")
    if isinstance(value, dict):
        for item in value.values():
            _reject_floats(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _reject_floats(item, depth + 1)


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
    try:
        record = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except RecursionError as error:
        raise RecordParseError(f"nesting deeper than {MAX_DEPTH}") from error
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
        encoded = signature_field.removeprefix("base64:")
        signature = b64decode(encoded, validate=True)
        # One signature, one spelling: base64 has spare bits in its last
        # character, so a lenient decoder accepts several strings for the same
        # bytes. Each spelling gives a record a different chain hash.
        if b64encode(signature).decode("ascii") != encoded:
            return False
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
    # Every Ed25519 did:key is 56 characters; checking first keeps decoding cheap.
    if not isinstance(did, str) or len(did) != 56 or not did.startswith("did:key:z"):
        raise ValueError("not an Ed25519 did:key identifier")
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
    if not isinstance(record, dict):
        return ["a record must be a JSON object"]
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
    # Identity is the signing key. The free-text observer.id is not used.
    key_id = observer.get("key_id")
    if isinstance(key_id, str) and subject.get("id") == key_id:
        failures.append(
            "the observer is the subject: a subject cannot sign its own record"
        )
    return failures


FINISHED_RESULTS = frozenset({"fulfilled", "failed"})
RESULTS = frozenset({"fulfilled", "failed", "unreachable", "inconclusive"})


def _section(record: dict, name: str) -> dict:
    value = record.get(name)
    return value if isinstance(value, dict) else {}


def _timestamp(value: object) -> datetime | None:
    """Read a schema timestamp (UTC, `Z`, optional milliseconds); None otherwise."""
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _same_text(a: object, b: object) -> bool:
    """True only for two equal strings: null, numbers and booleans never match."""
    return isinstance(a, str) and isinstance(b, str) and a == b


def _safe_chain_hash(record: object) -> str | None:
    """The chain hash, or None for a value that has no canonical form."""
    if not isinstance(record, dict):
        return None
    try:
        return chain_hash(record)
    except (ValueError, TypeError):
        return None


def check_outcome_report(
    report: dict, witness: dict, *, trusted_proxies: Iterable[str]
) -> list[str]:
    """Check whether a rating is bound to a witnessed interaction.

    Goal (SPEC.md, "Binding an outcome report"): a rating is bound only if a
    proxy that the consumer trusts signed a witness of a finished interaction
    between the rating's signer, as caller, and the rated subject, and the
    rating names that witness exactly. Every identity here is a signing key;
    free-text fields such as `observer.id` are never used.

    Args:
        report: A parsed `outcome_report` record.
        witness: The parsed `interaction_witness` record the report names.
        trusted_proxies: The did:key identifiers of the proxies the consumer
            trusts. An empty set binds nothing.

    Returns:
        Failure codes from the table in SPEC.md. An empty list means bound.
        Bound does not mean the rating is true.
    """
    trusted = {key for key in trusted_proxies if isinstance(key, str)}
    if not isinstance(report, dict) or not isinstance(witness, dict):
        return ["report_invalid" if not isinstance(report, dict) else "witness_invalid"]
    failures: list[str] = []
    if check_record(report):
        failures.append("report_invalid")
    if check_record(witness):
        failures.append("witness_invalid")
    if report.get("type") != "outcome_report":
        failures.append("report_type")
    if witness.get("type") != "interaction_witness":
        failures.append("witness_type")

    w_observation = _section(witness, "observation")
    r_observation = _section(report, "observation")
    if w_observation.get("method") != "proxy_witness":
        failures.append("witness_method")

    witness_key = _section(witness, "observer").get("key_id")
    report_key = _section(report, "observer").get("key_id")
    if not isinstance(witness_key, str) or witness_key not in trusted:
        failures.append("witness_untrusted")

    w_interaction = _section(witness, "interaction")
    r_interaction = _section(report, "interaction")
    caller = w_interaction.get("caller")
    try:
        public_key_from_did_key(caller)
    except ValueError:
        failures.append("caller_missing")
    else:
        if report_key != caller:
            failures.append("caller_mismatch")
    if not isinstance(report_key, str) or report_key == witness_key:
        failures.append("reporter_is_witness")

    witness_hash = _safe_chain_hash(witness)
    if witness_hash is None or r_interaction.get("witness") != witness_hash:
        failures.append("witness_hash_mismatch")
    if not _same_text(r_interaction.get("ref"), w_interaction.get("ref")):
        failures.append("interaction_mismatch")

    w_subject = _section(witness, "subject")
    r_subject = _section(report, "subject")
    if not _same_text(r_subject.get("id"), w_subject.get("id")) or any(
        (name in r_subject)
        if name not in w_subject
        else not _same_text(r_subject.get(name), w_subject[name])
        for name in ("card_hash", "deployment_id")
    ):
        # A rating names the subject, deployment and card the proxy saw, and no other.
        # A field the witness does not have must be absent (not null) in the rating.
        failures.append("subject_mismatch")

    capability = _section(witness, "claim").get("capability")
    if (
        not isinstance(capability, str)
        or _section(report, "claim").get("capability") != capability
    ):
        failures.append("capability_mismatch")

    witness_result = w_observation.get("result")
    report_result = r_observation.get("result")
    if not isinstance(report_result, str) or report_result not in RESULTS:
        failures.append("report_result_unknown")
    if not isinstance(witness_result, str) or witness_result not in FINISHED_RESULTS:
        failures.append("interaction_incomplete")
    elif witness_result == "failed" and report_result == "fulfilled":
        failures.append("result_contradicts_witness")

    witness_time = _timestamp(w_observation.get("observed_at"))
    report_time = _timestamp(r_observation.get("observed_at"))
    if witness_time is None or report_time is None or report_time < witness_time:
        failures.append("report_before_witness")
    return failures


def bound_reports(
    reports: Iterable[dict],
    witnesses: Iterable[dict],
    *,
    trusted_proxies: Iterable[str],
) -> list[dict]:
    """Return the ratings that are bound, at most one per witness.

    A rating sent more than once (the same signed bytes) counts once. If a
    caller signs two different ratings for one witness, neither is bound.
    Malformed records are skipped; this function does not raise on them.

    Args:
        reports: Parsed `outcome_report` records.
        witnesses: Parsed `interaction_witness` records.
        trusted_proxies: The did:key identifiers of the trusted proxies.

    Returns:
        The bound ratings, in the order first seen.
    """
    trusted = {key for key in trusted_proxies if isinstance(key, str)}
    by_hash: dict[str, dict] = {}
    for witness in witnesses:
        witness_hash = _safe_chain_hash(witness)
        if witness_hash is not None:
            by_hash.setdefault(witness_hash, witness)
    found: dict[str, dict[str, dict]] = {}
    for report in reports:
        report_hash = _safe_chain_hash(report)
        if report_hash is None:
            continue
        named = _section(report, "interaction").get("witness")
        witness = by_hash.get(named) if isinstance(named, str) else None
        if witness is None:
            continue
        if check_outcome_report(report, witness, trusted_proxies=trusted):
            continue
        found.setdefault(named, {}).setdefault(report_hash, report)
    return [next(iter(group.values())) for group in found.values() if len(group) == 1]


def _main(argv: list[str]) -> int:
    """Check record files, or check a report against its witness."""
    if len(argv) >= 5 and argv[0] == "bind" and argv[3] == "--trust":
        try:
            with open(argv[1], "rb") as report, open(argv[2], "rb") as witness:
                failures = check_outcome_report(
                    parse_record(report.read()),
                    parse_record(witness.read()),
                    trusted_proxies=argv[4:],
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
